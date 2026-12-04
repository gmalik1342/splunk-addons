"""Modular input entry point: Linear audit log (sourcetype linear:audit)."""

import import_declare_test  # noqa: F401  (UCC-generated: puts ../lib on sys.path)

from linear_audit.modinput import run

if __name__ == "__main__":
    run()
