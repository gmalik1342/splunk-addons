"""Modular input: match a Spur data feed against the IPs seen in your environment."""

from __future__ import annotations

import json
import sys
import traceback
from typing import Any, Dict
from urllib.parse import urlparse

from solnlib import conf_manager, log
from solnlib.modular_input import checkpointer
from splunklib import modularinput as smi

from . import ADDON_NAME, CONF_PREFIX
from .client import FeedClient, build_proxies, is_true
from .collector import collect, parse_feed, parse_retention
from .kvstore import KVCollections

INPUT_TYPE = "spur_feed_match"
SOURCETYPE_RUN = "spurai:run"
SOURCETYPE_MATCH = "spurai:match"
CHECKPOINT_COLLECTION = CONF_PREFIX + "_checkpoints"


def _context_from_uri(server_uri: str) -> Dict[str, Any]:
    parsed = urlparse(server_uri)
    return {"scheme": parsed.scheme, "host": parsed.hostname, "port": parsed.port}


def _realm(conf_name: str) -> str:
    return "__REST_CREDENTIAL__#{}#configs/conf-{}".format(ADDON_NAME, conf_name)


class SpurFeedMatchInput(smi.Script):
    def get_scheme(self) -> smi.Scheme:
        scheme = smi.Scheme("Spur Feed Match")
        scheme.description = ("Matches a Spur data feed against the IP addresses seen in your environment "
                              "and keeps the matches in a KV Store lookup.")
        scheme.use_external_validation = True
        scheme.streaming_mode_xml = True
        scheme.use_single_instance = False
        scheme.add_argument(smi.Argument("name", title="Name", description="Input name", required_on_create=True))
        scheme.add_argument(smi.Argument("account", title="Account", required_on_create=True))
        scheme.add_argument(smi.Argument("feed", title="Feed", required_on_create=True))
        scheme.add_argument(smi.Argument("retention_days", title="Retention (days)", required_on_create=False))
        scheme.add_argument(smi.Argument("index_matches", title="Index matches", required_on_create=False))
        scheme.add_argument(smi.Argument("rescan_new_ips", title="Check new IPs between releases",
                                         required_on_create=False))
        return scheme

    def validate_input(self, definition: smi.ValidationDefinition) -> None:
        params = definition.parameters
        if not params.get("account"):
            raise ValueError("Account is required.")
        parse_feed(params.get("feed"))
        parse_retention(params.get("retention_days"))

    def stream_events(self, inputs: smi.InputDefinition, ew: smi.EventWriter) -> None:
        meta = inputs.metadata
        session_key = meta["session_key"]
        context = _context_from_uri(meta["server_uri"])
        log.Logs.set_context()
        logger = log.Logs().get_logger("{}_{}".format(CONF_PREFIX, INPUT_TYPE))
        logger.setLevel(conf_manager.get_log_level(
            logger=logger, session_key=session_key, app_name=ADDON_NAME, conf_name=CONF_PREFIX + "_settings"))
        for stanza, params in inputs.inputs.items():
            try:
                self._run_input(stanza, params, session_key, context, logger, ew)
            except Exception as exc:  # noqa: BLE001 - log every failure, keep other stanzas running
                log.log_exception(logger, exc, "Collection Error",
                                  msg_before="input={} failed: {}".format(stanza, exc))

    def _run_input(self, stanza, params, session_key, context, logger, ew) -> None:
        account_name = params.get("account")
        if not account_name:
            raise ValueError("No account configured for this input.")
        index = params.get("index") or "default"
        input_name = stanza.split("://", 1)[-1]
        feed = parse_feed(params.get("feed"))

        cfm = conf_manager.ConfManager(session_key, ADDON_NAME, realm=_realm(CONF_PREFIX + "_account"), **context)
        try:
            account = cfm.get_conf(CONF_PREFIX + "_account").get(account_name)
        except conf_manager.ConfStanzaNotExistException as exc:
            raise ValueError("Account '{}' does not exist.".format(account_name)) from exc
        settings = conf_manager.ConfManager(session_key, ADDON_NAME, realm=_realm(CONF_PREFIX + "_settings"),
                                            **context)
        try:
            proxy = settings.get_conf(CONF_PREFIX + "_settings").get("proxy")
        except (conf_manager.ConfManagerException, conf_manager.ConfStanzaNotExistException):
            proxy = None

        client = FeedClient(token=account.get("api_token"), proxies=build_proxies(proxy), logger=logger)
        store = KVCollections.connect(session_key, **context)
        checkpoints = checkpointer.KVStoreCheckpointer(CHECKPOINT_COLLECTION, session_key, ADDON_NAME, **context)
        checkpoint_key = "{}__{}".format(INPUT_TYPE, input_name)

        def write(sourcetype: str, payload: Dict[str, Any]) -> None:
            ew.write_event(smi.Event(
                data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                index=index, sourcetype=sourcetype, source=stanza, stanza=stanza))

        def emit_run(summary: Dict[str, Any]) -> None:
            summary["input"] = input_name
            summary["account"] = account_name
            write(SOURCETYPE_RUN, summary)

        index_matches = is_true(params.get("index_matches", "1"))
        stats = collect(
            client=client, feed=feed, store=store,
            state=checkpoints.get(checkpoint_key),
            save_state=lambda state: checkpoints.update(checkpoint_key, state),
            emit_run=emit_run,
            emit_match=(lambda doc: write(SOURCETYPE_MATCH, doc)) if index_matches else None,
            retention_days=parse_retention(params.get("retention_days")),
            rescan_new_ips=is_true(params.get("rescan_new_ips", "1")),
            logger=logger,
        )
        logger.info("input=%s feed=%s status=%s matched=%d", stanza, feed, stats.status, stats.matched_ips)


def run() -> None:
    try:
        sys.exit(SpurFeedMatchInput().run(sys.argv))
    except Exception:  # noqa: BLE001
        sys.stderr.write(traceback.format_exc())
        sys.exit(1)
