"""Shared TLS configuration for the two loopback suite clients."""
import ssl
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx fails on the current endpoint rather than forwarding a request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def suite_opener(cafile):
    context = ssl.create_default_context(cafile=cafile)
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect
    )


def open_with(opener, request, *, timeout):
    if opener is None:
        raise RuntimeError("Suite TLS trust has not been configured")
    return opener.open(request, timeout=timeout)
