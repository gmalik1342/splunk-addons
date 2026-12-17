"""Shared code for the Anonymous Login Insights Add-on for Spur.

Kept free of Splunk imports (except kvstore.py and modinput.py, which import
splunklib lazily) so it can be unit tested outside Splunk.
"""

ADDON_NAME = "TA-spur-anonymous-insights"
CONF_PREFIX = "ta_spur_anonymous_insights"
ADDON_VERSION = "1.0.0"
USER_AGENT = "{}/{}".format(ADDON_NAME, ADDON_VERSION)

WATCHLIST_COLLECTION = "spurai_watchlist"
CONTEXT_COLLECTION = "spurai_ip_context"
