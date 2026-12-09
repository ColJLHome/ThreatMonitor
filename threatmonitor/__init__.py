"""ThreatMonitor: watch security news and CVE feeds for the software you run."""

# Verify HTTPS certificates against the operating system's certificate store (on Windows, the same
# store browsers use) instead of Python's bundled list. Proxies that inspect HTTPS re-sign traffic
# with an organisation's own root certificate, which IT installs in that store; without this every
# source fails with "certificate verify failed". This must run before requests is imported.
# Set THREATMONITOR_SYSTEM_CERTS=0 to use Python's bundled certificates instead.
import os as _os

SYSTEM_CERTS = False
if _os.environ.get("THREATMONITOR_SYSTEM_CERTS", "1") != "0":
    try:
        import truststore as _truststore

        _truststore.inject_into_ssl()
        SYSTEM_CERTS = True
    except ImportError:  # requirements not reinstalled since truststore was added
        pass
