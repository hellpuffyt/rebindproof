"""Each library through its documented interface, with redirects switched on where needed."""


def advocate_get(url):
    import advocate

    return advocate.get(url, timeout=5).text


async def drawbridge_get(url):
    import drawbridge

    return (await drawbridge.get(url)).text


async def safehttpx_get(url):
    import safehttpx

    return (await safehttpx.get(url, follow_redirects=True)).text


def requests_hardened_get(url):
    from requests_hardened import Config, Manager

    manager = Manager(
        Config(
            default_timeout=(2, 5),
            never_redirect=False,
            ip_filter_enable=True,
            ip_filter_allow_loopback_ips=False,
        )
    )
    return manager.send_request("GET", url).text


def datamodel_get_body(url):
    """https://github.com/advisories/GHSA-vx7x-vcc2-c44g: 0.62.0 is affected, 0.63.0 is fixed."""
    from datamodel_code_generator.http import get_body

    return get_body(url)
