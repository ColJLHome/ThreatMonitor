"""ThreatMonitor: watch security news and CVE feeds for the software you run."""

# Verify HTTPS certificates against the operating system's certificate store (on Windows, the same
# store browsers use) instead of Python's bundled list. Proxies that inspect HTTPS re-sign traffic
# with an organisation's own root certificate, which IT installs in that store; without this every
# source fails with "certificate verify failed". This must run before requests is imported.
# Set THREATMONITOR_SYSTEM_CERTS=0 to use Python's bundled certificates instead.
import os as _os
import ssl as _ssl

ORIGINAL_SSLCONTEXT = _ssl.SSLContext  # plain OpenSSL context, kept for the diagnostics certificate probe
SYSTEM_CERTS = False
SYSTEM_CERTS_REASON = ""
if _os.environ.get("THREATMONITOR_SYSTEM_CERTS", "1") == "0":
    SYSTEM_CERTS_REASON = "turned off by THREATMONITOR_SYSTEM_CERTS=0"
else:
    try:
        import truststore as _truststore

        _truststore.inject_into_ssl()
        SYSTEM_CERTS = True
    except ImportError:  # requirements not reinstalled since truststore was added
        SYSTEM_CERTS_REASON = "the truststore package is not installed"
    except Exception as _exc:  # noqa: BLE001 - never stop the app starting over this
        SYSTEM_CERTS_REASON = f"truststore failed to load: {_exc}"
