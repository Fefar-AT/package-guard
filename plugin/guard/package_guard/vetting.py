"""Deterministic vetting: official registry metadata + OSV lookup.

Produces an immutable review report per unknown package. Never downloads
or executes candidate package code — metadata only.

Standard library only.
"""
from __future__ import annotations

import ast
import base64
import configparser
import json
import os
import re
import shlex
import ssl
import sys
import threading
import time
import tomllib
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import store  # noqa: E402
import trusted_catalog  # noqa: E402

USER_AGENT = "package-guard/1.0"
TIMEOUT_SECONDS = 8.0
# Full npm packuments for popular packages can be tens of megabytes.
MAX_BODY_BYTES = 64 * 1024 * 1024
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
# OSV accepts up to 1000 queries per batch call.
OSV_BATCH_SIZE = 1000
_OSV_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI"}

# Thresholds for the deterministic risk signals derived from registry metadata
# the review already fetched. Each one is evidence the approval prompt renders
# for the human; none changes the verdict and none is a score.
FRESH_PACKAGE_DAYS = 90
FRESH_VERSION_DAYS = 7
STALE_PUBLISH_DAYS = 3 * 365
MIN_RELEASES = 3
_PYPI_INACTIVE = "Development Status :: 7 - Inactive"

# The reputation tier: deterministic facts that say whether a package is the
# established thing under its name, so the human can approve it without an
# LLM research pass. `established` is not a verdict and not a score: every
# criterion is a threshold the prompt renders, and one unmet criterion sends
# the review to the vetter.
# npm reads the registry's own downloads and search endpoints. PyPI serves
# neither, so both its own count and its near-name giants come from the
# top-15,000 list that hugovk publishes monthly from PyPI's public download
# data (30-day counts; the list's cut-off sits above the established floor,
# so a package outside the list cannot pass the floor and its count is
# bounded above by the cut-off). A third party, and one that can only make a
# package unresolved: a wrong or missing number sends it to the vetter, never
# past it. Per-package download APIs rate-limit a batch, so one list is
# fetched instead.
NPM_DOWNLOADS_URL = "https://api.npmjs.org/downloads/point/last-week/"
NPM_SEARCH_URL = "https://registry.npmjs.org/-/v1/search"
# The list moved from hugovk.github.io, which now answers with a redirect to
# this host. A cross-host redirect is refused (`_request_json`), so the URL
# names the host that serves the list.
PYPI_TOP_URL = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
GITHUB_RAW_URL = "https://raw.githubusercontent.com"
ESTABLISHED_MIN_AGE_DAYS = 365
ESTABLISHED_MIN_RELEASES = 5
ESTABLISHED_MIN_WEEKLY_DOWNLOADS = 10_000
# A name one edit from a package with this many times its downloads is the
# lookalike shape (the vetter's D2 rule, computed here).
LOOKALIKE_DOWNLOAD_RATIO = 100
# A scoped npm name with this many weekly downloads of its own is not called a
# lookalike of its unscoped base name (`_lookalike`).
SCOPED_NAME_MIN_WEEKLY_DOWNLOADS = 100_000
NEAR_NAME_SEARCH_SIZE = 20
# The bulk downloads endpoint takes at most 128 names; searched neighbours
# come first, then the enumerated mutations.
NEAR_NAME_BULK_LIMIT = 100
# License is evidence for the human, never a criterion of the tier: a license
# is policy, not identity, and no license string tells a lookalike from the
# real package. The review records a short display string and one of these
# classes. Ids are SPDX, matched case-insensitively.
LICENSE_CLASSES = ("permissive", "weak-copyleft", "strong-copyleft", "proprietary", "unknown")
PERMISSIVE_LICENSES = frozenset({
    "MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "PSF-2.0", "Python-2.0",
    "0BSD", "Unlicense", "CC0-1.0", "Zlib", "MIT-0", "X11", "BlueOak-1.0.0", "Unicode-3.0",
    "Unicode-DFS-2016", "BSD-1-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause-Clear", "BSL-1.0",
    "NCSA", "UPL-1.0", "WTFPL", "MIT-CMU", "HPND", "PostgreSQL", "curl", "Python-2.0.1",
    "zlib-acknowledgement", "libpng-2.0", "CC-BY-3.0", "CC-BY-4.0", "AFL-3.0", "Artistic-2.0",
    # Not SPDX ids: what a bare "BSD License" classifier or a public-domain
    # dedication is shown as.
    "BSD", "Public Domain",
})
# Version families by prefix, after an `-only`, `-or-later` or `+` suffix is
# dropped.
_COPYLEFT_FAMILIES = (
    ("agpl", "strong-copyleft"), ("gpl", "strong-copyleft"), ("sspl", "strong-copyleft"),
    ("osl", "strong-copyleft"), ("lgpl", "weak-copyleft"), ("mpl", "weak-copyleft"),
    ("epl", "weak-copyleft"), ("cddl", "weak-copyleft"), ("eupl", "weak-copyleft"),
    ("cpl", "weak-copyleft"), ("ms-rl", "weak-copyleft"),
)
# Exceptions that let code link against a GPL library without taking its terms.
_LINKING_EXCEPTIONS = frozenset({
    "classpath-exception-2.0", "gcc-exception-2.0", "gcc-exception-3.1", "llvm-exception",
    "linking-exception", "openjdk-assembly-exception-1.0",
})
# Free-text names (trove classifiers, and what authors write in a short PyPI
# `license` field) mapped to an SPDX id, lower case.
_LICENSE_NAMES = {
    "mit": "MIT", "mit license": "MIT", "the mit license": "MIT", "mit licence": "MIT",
    "expat": "MIT", "mit no attribution license (mit-0)": "MIT-0",
    "bsd": "BSD", "bsd license": "BSD", "bsd licence": "BSD",
    "new bsd": "BSD-3-Clause", "new bsd license": "BSD-3-Clause", "modified bsd license": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause", "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause", "bsd-3": "BSD-3-Clause",
    "2-clause bsd license": "BSD-2-Clause", "bsd 2-clause": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause", "simplified bsd": "BSD-2-Clause", "bsd-2": "BSD-2-Clause",
    "apache": "Apache-2.0", "apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0", "apache license 2.0": "Apache-2.0", "apache license, version 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0", "apache software license": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "isc": "ISC", "isc license": "ISC", "isc license (iscl)": "ISC",
    "psf": "PSF-2.0", "psf license": "PSF-2.0", "python software foundation license": "PSF-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0", "mozilla public license 2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0", "mozilla public license 1.1 (mpl 1.1)": "MPL-1.1",
    "the unlicense": "Unlicense", "the unlicense (unlicense)": "Unlicense", "unlicense": "Unlicense",
    "zlib": "Zlib", "zlib/libpng license": "Zlib",
    "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0",
    "boost software license 1.0 (bsl-1.0)": "BSL-1.0",
    "universal permissive license (upl)": "UPL-1.0", "blue oak model license (blueoak-1.0.0)": "BlueOak-1.0.0",
    "public domain": "Public Domain",
    "gnu general public license (gpl)": "GPL", "gpl": "GPL",
    "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.0-only",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "gnu library or lesser general public license (lgpl)": "LGPL", "lgpl": "LGPL",
    "eclipse public license 1.0 (epl-1.0)": "EPL-1.0", "eclipse public license 2.0 (epl-2.0)": "EPL-2.0",
    "other/proprietary license": "Proprietary", "proprietary": "Proprietary",
}
# The longest display string the report keeps.
_LICENSE_DISPLAY_MAX = 80
# Calls the reputation step can add to one review. npm: downloads (1), the
# repository manifest (up to 2 on the default branch and 1 at the release
# tag), the near-name search (1) and the neighbours' downloads in one bulk
# call (1). PyPI: the top list (1, once per process) and the repository build
# files (up to 3: pyproject.toml, then setup.cfg and setup.py).
# hook._REVIEW_CALLS carries the per-review total the review budget bounds;
# PyPI's three mandatory calls plus four fit under the same eight.
REPUTATION_CALLS = 6
_SAFE_SEGMENT = re.compile(r"[A-Za-z0-9_.-]+")
_SAFE_PATH = re.compile(r"[A-Za-z0-9_./@-]+")
_NPM_UNSCOPED = re.compile(r"[a-z0-9][a-z0-9._-]*")


class ProviderError(Exception):
    """A mandatory evidence provider failed. Unknown packages fail closed."""


class TransientProviderError(ProviderError):
    """A timeout or a connection reset: the one failure a mandatory call
    retries (`_mandatory_json`). An HTTP status is never transient."""


class ResponseTooLarge(ProviderError):
    """A provider answered with more than MAX_BODY_BYTES. Only the npm
    packument has a smaller document to fall back to (`_vet_npm`); anywhere
    else this fails closed like any provider failure."""


class HardDeny(Exception):
    """Deterministic evidence that forbids this package outright."""


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to HTTPS on the host that was asked.

    Every provider host is named in this module, and a sandbox egress
    allowlist names the same hosts. A redirect to another host would read
    evidence from a source nobody chose, or fail somewhere the report cannot
    explain, so it is a provider failure. A same-host redirect (PyPI
    normalising a project name) is followed.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if new.scheme != "https" or (new.hostname or "").lower() != (old.hostname or "").lower():
            raise ProviderError(f"{req.full_url}: HTTP {code} redirect to another host "
                                f"({new.scheme}://{new.hostname}) refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# Where a system keeps its CA bundle as one file. The guard's Python is a
# uv-managed build whose OpenSSL looks in /etc/ssl/cert.pem and a hashed
# /etc/ssl/certs; NixOS has neither, only the bundle file, so every HTTPS call
# failed there with CERTIFICATE_VERIFY_FAILED.
_SYSTEM_CA_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",   # Debian, Ubuntu, NixOS, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",     # Fedora, RHEL
    "/etc/ssl/ca-bundle.pem",               # openSUSE
)
_HASHED_CERT = re.compile(r"[0-9a-f]{8}\.\d+\Z")
_CERT_HINT = ("this machine's certificate store was not found or does not cover the host; "
              "set SSL_CERT_FILE to your CA bundle file and start Claude Code again")


def _system_ca_bundle(environ=None, default_paths=None, exists=os.path.isfile,
                      listdir=os.listdir, platform=None) -> str | None:
    """A CA bundle file to load, or None when Python's own defaults will do.

    The environment wins: with SSL_CERT_FILE or SSL_CERT_DIR set, OpenSSL reads
    them and this returns None. So does a default cafile that exists, or a
    default capath holding hashed certificates. Only when the defaults are empty
    is a known system bundle named. Verification is never relaxed.
    """
    environ = os.environ if environ is None else environ
    # Linux only. On Windows `/etc/ssl/...` is a path on the current drive that
    # any local user can create, and loading it would replace the system store.
    if not (sys.platform if platform is None else platform).startswith("linux"):
        return None
    if environ.get("SSL_CERT_FILE") or environ.get("SSL_CERT_DIR"):
        return None
    paths = ssl.get_default_verify_paths() if default_paths is None else default_paths
    if paths.openssl_cafile and exists(paths.openssl_cafile):
        return None
    try:
        if paths.openssl_capath and any(_HASHED_CERT.match(n) for n in listdir(paths.openssl_capath)):
            return None
    except OSError:
        pass
    for candidate in (environ.get("NIX_SSL_CERT_FILE"), *_SYSTEM_CA_BUNDLES):
        if candidate and exists(candidate):
            return candidate
    return None


def _build_opener():
    handlers = [_SameHostRedirect()]
    try:
        bundle = _system_ca_bundle()
        if bundle:
            handlers.append(urllib.request.HTTPSHandler(
                context=ssl.create_default_context(cafile=bundle)))
    except (OSError, ssl.SSLError):
        pass  # the default context stands; a bad bundle must not stop the guard loading
    return urllib.request.build_opener(*handlers)


class _LazyOpener:
    """The opener, built on the first request.

    The hook imports this module for every command, most of which make no
    request; where a bundle file is loaded, parsing it costs tens of
    milliseconds, so it is paid only by a run that goes to the network.
    """

    def __init__(self):
        self._built = None

    def _opener(self):
        if self._built is None:
            self._built = _build_opener()
        return self._built

    @property
    def handlers(self):
        return self._opener().handlers

    def open(self, *args, **kwargs):
        return self._opener().open(*args, **kwargs)


_OPENER = _LazyOpener()

# Documents the review reads as text rather than JSON: the build files of a
# repository's Python project.
_TEXT_SUFFIXES = (".toml", ".cfg", ".py")


def _transient(exc) -> bool:
    """A timeout or a connection reset, raised directly or wrapped by urllib."""
    if isinstance(exc, urllib.error.HTTPError):
        return False
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    return isinstance(reason, (TimeoutError, ConnectionResetError))


def _declared_length(response) -> int | None:
    headers = getattr(response, "headers", None)
    try:
        value = headers.get("Content-Length") if headers is not None else None
        return int(value) if value is not None else None
    except (TypeError, ValueError, AttributeError):
        return None


# npm limits two endpoints per client address and answers a call over the limit
# with HTTP 429. Measured: the search endpoint takes about 10 calls in 10
# seconds and the downloads endpoint 40 in a minute, a refused call is not
# counted against either, and the answer's Retry-After is 0. One npm review
# makes one search call and two downloads calls, and the hook runs eight
# reviews at a time, so a project with a dozen npm packages went over both
# limits; every refused check left a sound package unresolved and sent it to
# the vetter. Calls to these endpoints are paced for the whole process: at most
# this many in the endpoint's window.
NPM_SEARCH_CALLS_PER_WINDOW = 8
NPM_SEARCH_WINDOW_SECONDS = 10.0
NPM_DOWNLOADS_CALLS_PER_WINDOW = 40
NPM_DOWNLOADS_WINDOW_SECONDS = 60.0
# A call answered with HTTP 429 waits and is sent again. A paced endpoint's
# limit is known, so the wait is the time one call takes at its sustained rate
# (window / calls), calls then go to it one at a time at that rate for one
# window, and a call keeps trying while its waits fit. For any other provider
# the wait is RATE_LIMIT_WAIT_SECONDS, the other calls to that host are held
# meanwhile, and the call is sent at most RATE_LIMIT_ATTEMPTS times. A
# Retry-After that names 1 to RATE_LIMIT_MAX_RETRY_AFTER_SECONDS whole seconds
# is the wait. One that names more is a wait the guard does not make: the call
# is not sent again.
RATE_LIMIT_WAIT_SECONDS = 3.0
RATE_LIMIT_ATTEMPTS = 3
RATE_LIMIT_MAX_RETRY_AFTER_SECONDS = 30
# One call waits at most this long in all, for its turn and after 429s
# together: two windows of the slower endpoint. A deadline
# (`set_retry_deadline`) bounds every wait as well. And the wait is paid once
# while the limit stays: when a call to an endpoint has ended in a 429 for
# good, the later calls to that endpoint in this process are sent once, with
# no wait and no second send, until one of them is answered.
RATE_LIMIT_MAX_WAIT_SECONDS = 120.0
_PACED_ENDPOINTS = (
    (NPM_SEARCH_URL, NPM_SEARCH_CALLS_PER_WINDOW, NPM_SEARCH_WINDOW_SECONDS),
    (NPM_DOWNLOADS_URL, NPM_DOWNLOADS_CALLS_PER_WINDOW, NPM_DOWNLOADS_WINDOW_SECONDS),
)
# The clock and the sleep of the pacing below, named so a test can replace them.
_clock = time.monotonic
_sleep = time.sleep


def _endpoint(url: str) -> tuple:
    """`(key, calls, window)`: the paced endpoint `url` belongs to with its calls
    per window, or its host with None for both. The key is what an HTTP 429 holds."""
    for prefix, calls, window in _PACED_ENDPOINTS:
        if url.startswith(prefix):
            return prefix, calls, window
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}", None, None


class _Pacer:
    """When each endpoint was called, until when it is held, and whether it is slowed.

    One per process, shared by the review threads. `_sent` holds the times of
    the calls counted in an endpoint's window; a refused call is taken out
    again, as the far side does not count it. `_held` is the time before which
    no call goes. `_slow` is the time until which calls go one at a time.
    `_spent` holds the endpoints whose limit did not lift for one call: a limit
    that stays would otherwise cost every later call the same full wait. An
    endpoint leaves it when a call to it is answered.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._sent = {}
        self._held = {}
        self._slow = {}
        self._spent = set()

    def turn(self, key: str, calls, window, now: float) -> float:
        """0.0 when a call may go now, and it is counted; else the seconds until one may."""
        with self._lock:
            ready = self._held.get(key, now)
            if calls:
                sent = self._sent.setdefault(key, [])
                while sent and sent[0] <= now - window:
                    del sent[0]
                if len(sent) >= calls:
                    ready = max(ready, sent[len(sent) - calls] + window)
            if ready > now:
                return ready - now
            if calls:
                sent.append(now)
                if now < self._slow.get(key, now):
                    self._held[key] = now + window / calls
            return 0.0

    def count(self, key: str, calls, now: float) -> None:
        """A call that goes without its turn, because the wait did not fit."""
        if calls:
            with self._lock:
                self._sent.setdefault(key, []).append(now)

    def refused(self, key: str, calls, window, sent_at: float, now: float, wait: float) -> None:
        """The call counted at `sent_at` was answered with HTTP 429: nothing goes
        to the endpoint for `wait`, and a paced one is slowed for one window."""
        with self._lock:
            self._held[key] = max(self._held.get(key, now), now + wait)
            if calls:
                self._slow[key] = now + window
                if sent_at in self._sent.get(key, ()):
                    self._sent[key].remove(sent_at)

    def uncount(self, key: str, sent_at: float) -> None:
        """The call counted at `sent_at` was refused and is not sent again: it is
        taken out of the window, as the far side does not count it."""
        with self._lock:
            if sent_at in self._sent.get(key, ()):
                self._sent[key].remove(sent_at)

    def give_up(self, key: str) -> None:
        """A call to the endpoint ended in HTTP 429 for good."""
        with self._lock:
            self._spent.add(key)

    def gave_up(self, key: str) -> bool:
        with self._lock:
            return key in self._spent

    def answered(self, key: str) -> None:
        """A call to the endpoint was answered: its limit has lifted, so the
        calls after this one wait for their turn and after a 429 again."""
        with self._lock:
            self._spent.discard(key)

    def reset(self) -> None:
        with self._lock:
            self._sent.clear()
            self._held.clear()
            self._slow.clear()
            self._spent.clear()


_PACER = _Pacer()


def _wait_fits(seconds: float, waited: float) -> bool:
    """May a call wait `seconds` more, having waited `waited` already?

    Never past RATE_LIMIT_MAX_WAIT_SECONDS in all. Under the hook's deadline
    (`set_retry_deadline`) the wait and one whole request must also end before
    it, the rule of `_retry_fits`: a wait spends time inside the review budget
    and never after it.
    """
    if waited + seconds > RATE_LIMIT_MAX_WAIT_SECONDS:
        return False
    deadline = _retry_deadline
    return deadline is None or _clock() + seconds + TIMEOUT_SECONDS <= deadline


def _await_turn(key: str, calls, window, waited: float, again: bool = False) -> tuple:
    """Wait for the endpoint to take one more call: `(waited, sent_at)`, the
    seconds this call has waited in all and the time it is counted at.

    A wait that does not fit is not made, and none is made for an endpoint a
    call has given up on (`_Pacer.give_up`). A first send then goes at once, as
    every call did before pacing, and is counted. A send after an HTTP 429
    (`again`) is not made at all, and `sent_at` is None: a refused call sent
    again with no wait would be refused again, as fast as the far side answers.
    The call whose own wait did not fit records the give-up. One stopped by
    another call's give-up records nothing: an answer that arrived meanwhile
    has ended that give-up (`_Pacer.answered`).
    """
    while True:
        now = _clock()
        spent = _PACER.gave_up(key)
        if spent and again:
            return waited, None  # also a call that was asleep when another gave up
        wait = _PACER.turn(key, calls, window, now)
        if not wait:
            return waited, now
        if spent or not _wait_fits(wait, waited):
            if again:
                _PACER.give_up(key)
                return waited, None
            _PACER.count(key, calls, now)
            return waited, now
        _sleep(wait)
        waited += wait


def _retry_after_seconds(exc):
    """The whole seconds a 429's Retry-After names, or None: no header, a date,
    a fraction, a sign. A number too long to be a time counts as over the maximum."""
    try:
        value = exc.headers.get("Retry-After")
    except AttributeError:  # an HTTPError built with no headers
        return None
    text = value.strip() if isinstance(value, str) else ""
    if not (text.isascii() and text.isdigit()):
        return None
    return int(text) if len(text) <= 9 else RATE_LIMIT_MAX_RETRY_AFTER_SECONDS + 1


def _rate_limit_wait(exc, calls, window):
    """The seconds to wait after an HTTP 429, or None when the call is not to
    be sent again.

    A Retry-After of 1 to RATE_LIMIT_MAX_RETRY_AFTER_SECONDS is the wait. One
    that names more is None: the far side asked for a wait the guard does not
    make, and asking sooner is what it said not to do. Anything else in the
    header (npm sends 0) is not used, and the wait is one call's time at a
    paced endpoint's own rate, or the fixed wait.
    """
    named = _retry_after_seconds(exc)
    if named is not None and named > RATE_LIMIT_MAX_RETRY_AFTER_SECONDS:
        return None
    if named:
        return float(named)
    return window / calls if calls else RATE_LIMIT_WAIT_SECONDS


def _request_json(url: str, data=None):
    """HTTPS GET/POST returning parsed JSON. 404 returns None.

    A call to a paced endpoint waits for its turn, and a call answered with
    HTTP 429 is sent again after a wait (`_await_turn`, `_rate_limit_wait`):
    at a paced endpoint while its waits fit, elsewhere RATE_LIMIT_ATTEMPTS
    sends at most. Once a call to an endpoint has ended in a 429, the later
    calls to it are sent once (`_Pacer.give_up`), until the endpoint answers
    one of them (`_Pacer.answered`).
    """
    if not url.startswith("https://"):
        raise ProviderError(f"refusing non-HTTPS provider URL: {url}")
    body = None
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    key, calls, window = _endpoint(url)
    waited, sends = 0.0, 0
    while True:
        waited, sent_at = _await_turn(key, calls, window, waited, again=sends > 0)
        if sent_at is None:
            raise ProviderError(f"{url}: HTTP 429")
        sends += 1
        # A new Request for every send, never one opened twice. An opener's
        # handlers change the Request they are given (`ProxyHandler` calls
        # `Request.set_proxy`): behind an HTTPS proxy a second open of the same
        # object sends the whole URL as its request line, and a third goes
        # through the plain-HTTP handler, unencrypted.
        request = urllib.request.Request(url, data=body, headers=headers)
        try:
            with _OPENER.open(request, timeout=TIMEOUT_SECONDS) as response:
                # A declared length over the cap is refused before the body is
                # read: the 68 MB packument of @prisma/client took 95 s to read.
                declared = _declared_length(response)
                if declared is not None and declared > MAX_BODY_BYTES:
                    raise ResponseTooLarge(f"{url}: response of {declared} bytes exceeds the "
                                           f"{MAX_BODY_BYTES}-byte limit")
                raw = response.read(MAX_BODY_BYTES + 1)
            # The endpoint answered, so a give-up recorded for it is over.
            _PACER.answered(key)
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                _PACER.answered(key)  # "no such document" is an answer too
                return None
            wait, spent = None, _PACER.gave_up(key)
            if exc.code == 429 and not spent and (calls or sends < RATE_LIMIT_ATTEMPTS):
                wait = _rate_limit_wait(exc, calls, window)
            if wait is None or not _wait_fits(wait, waited):
                if exc.code == 429:
                    # The refused send is not counted, here as at the far side:
                    # when the limit lifts, the window holds only answered calls.
                    _PACER.uncount(key, sent_at)
                    # This call's waits are used up, or the far side named a wait
                    # the guard does not make. The limit has not lifted for this
                    # call, so the calls after it do not wait for it either. A
                    # call refused while the endpoint was given up on already
                    # records nothing, as in `_await_turn`.
                    if not spent:
                        _PACER.give_up(key)
                raise ProviderError(f"{url}: HTTP {exc.code}")
            # The endpoint said to slow down: nothing goes to it until this call's
            # wait is over, and the next turn of the loop makes that wait. The
            # refused answer is closed first, not left open through the wait.
            exc.close()
            _PACER.refused(key, calls, window, sent_at, _clock(), wait)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if _transient(exc):
                raise TransientProviderError(f"{url}: {exc}")
            if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
                raise ProviderError(f"{url}: {exc} ({_CERT_HINT})")
            raise ProviderError(f"{url}: {exc}")
    if len(raw) > MAX_BODY_BYTES:
        raise ResponseTooLarge(f"{url}: response exceeds the {MAX_BODY_BYTES}-byte limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ProviderError(f"{url}: response is not UTF-8")
    # One seam for every provider, so a test that replaces this function
    # replaces all of them. A repository's Python build files are the only
    # non-JSON documents the review reads; they are returned as text. Only on
    # the raw-file host: a registry name may itself end in `.py`.
    if url.startswith(GITHUB_RAW_URL + "/") and url.endswith(_TEXT_SUFFIXES):
        return text
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise ProviderError(f"{url}: response is not valid JSON")


# A mandatory provider call (the registry documents and OSV) is retried once
# after a timeout or a connection reset. An HTTP status is not this retry's
# business: a 429 is waited out inside `_request_json`, for every call, and no
# other status is sent again. The hook sets the deadline
# (`set_retry_deadline`): a retry starts only when the backoff and one more
# full request still end before it, so every retry is over before the review
# deadline and the hook's budget arithmetic is unchanged. Outside the hook,
# `cli.py show`, `cli.py reconcile` and the baseline plan set a deadline of
# their own. With none set (any other CLI call) the one retry is always allowed.
RETRY_BACKOFF_SECONDS = 1.0
_retry_deadline = None


def set_retry_deadline(deadline) -> None:
    """A time.monotonic() value no retry may run past, or None for no bound."""
    global _retry_deadline
    _retry_deadline = deadline


def _retry_fits() -> bool:
    deadline = _retry_deadline
    return deadline is None or time.monotonic() + RETRY_BACKOFF_SECONDS + TIMEOUT_SECONDS <= deadline


def _mandatory_json(url: str, data=None):
    """`_request_json` for a mandatory provider, with its one retry."""
    try:
        return _request_json(url, data)
    except TransientProviderError:
        if not _retry_fits():
            raise
    time.sleep(RETRY_BACKOFF_SECONDS)
    return _request_json(url, data)


# ---------------------------------------------------------------------------
# Registry providers
# ---------------------------------------------------------------------------

def _repository_from(value) -> str | None:
    if isinstance(value, dict):
        value = value.get("url")
    return value if isinstance(value, str) and value else None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _age_days(stamp, now: datetime) -> int | None:
    parsed = _parse_iso(stamp)
    if parsed is None:
        return None
    return max(0, int((now - parsed).total_seconds() // 86400))


_SHA1_HEX = re.compile(r"^[0-9a-f]{40}$")


def _npm_sha1_artifacts(dist) -> list:
    """`dist.shasum` (the tarball's sha1, hex) as the `sha1-<base64>` digest a Yarn Classic lock
    carries for an entry with no sha512 (Frappe v11 to v14), so that a lock naming only a sha1
    can be compared with what the review saw (D5). Empty when the registry gave none."""
    shasum = dist.get("shasum") if isinstance(dist, dict) else None
    if isinstance(shasum, str) and _SHA1_HEX.match(shasum.strip().lower()):
        return ["sha1-" + base64.b64encode(bytes.fromhex(shasum.strip().lower())).decode()]
    return []


def _text(value) -> str | None:
    """A registry field that is a string, or a dict carrying one under a known key."""
    if isinstance(value, dict):
        value = value.get("type") or value.get("name") or value.get("url")
    if isinstance(value, bool):
        return "yes" if value else None
    return value if isinstance(value, str) and value else None


def _count(value) -> int | None:
    return len(value) if isinstance(value, (dict, list)) else None


# ---------------------------------------------------------------------------
# License: a display string and a class, never a criterion
# ---------------------------------------------------------------------------

# AND keeps the lowest rank, OR the highest. An id the review does not know
# sits under every copyleft class: it may be anything.
_CLASS_RANK = {"permissive": 4, "weak-copyleft": 3, "strong-copyleft": 2, "unknown": 1, "proprietary": 0}
_LICENSE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:+-]*")
_CANONICAL_LICENSE = {name.lower(): name for name in PERMISSIVE_LICENSES}
_SPDX_OPERATORS = ("AND", "OR", "WITH")


def _license_id_class(license_id: str) -> str:
    """The class of one license id, ignoring an `-only`, `-or-later` or `+` suffix."""
    key = license_id.lower()
    if key in ("unlicensed", "proprietary") or key.startswith("see license in"):
        return "proprietary"
    base = re.sub(r"(-only|-or-later|\+)$", "", key)
    if key in _CANONICAL_LICENSE or base in _CANONICAL_LICENSE:
        return "permissive"
    for prefix, license_class in _COPYLEFT_FAMILIES:
        if base.startswith(prefix):
            return license_class
    return "unknown"


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= _LICENSE_DISPLAY_MAX else text[:_LICENSE_DISPLAY_MAX - 1] + "…"


def _combine_licenses(parts: list, operator: str) -> tuple:
    """(display, class, every id recognised, compound) for parts joined by AND or OR."""
    if len(parts) == 1:
        return parts[0]
    display = f" {operator} ".join(f"({p[0]})" if p[3] else p[0] for p in parts)
    pick = min if operator == "AND" else max
    license_class = pick((p[1] for p in parts), key=_CLASS_RANK.__getitem__)
    return display, license_class, all(p[2] for p in parts), True


def _spdx(text) -> tuple | None:
    """(display, class, every id recognised) for an SPDX license expression,
    or None when the text is not one.

    Operators and ids are matched case-insensitively; WITH binds tighter than
    AND, which binds tighter than OR. WITH keeps the class of the license it
    qualifies, except that a linking exception makes a GPL weak copyleft.
    """
    tokens = re.findall(r"\(|\)|[^\s()]+", text or "")
    if not tokens or len(tokens) > 100:
        return None
    position = 0

    def peek():
        return tokens[position].upper() if position < len(tokens) else None

    def take():
        nonlocal position
        if position >= len(tokens):
            raise ValueError("expression ends early")
        position += 1
        return tokens[position - 1]

    def expression(depth):
        if depth > 20:
            raise ValueError("nested too deeply")
        parts = [term(depth)]
        while peek() == "OR":
            take()
            parts.append(term(depth))
        return _combine_licenses(parts, "OR")

    def term(depth):
        parts = [factor(depth)]
        while peek() == "AND":
            take()
            parts.append(factor(depth))
        return _combine_licenses(parts, "AND")

    def factor(depth):
        token = take()
        if token == "(":
            inner = expression(depth + 1)
            if take() != ")":
                raise ValueError("unbalanced parenthesis")
            return inner
        if token == ")" or token.upper() in _SPDX_OPERATORS or not _LICENSE_ID.fullmatch(token):
            raise ValueError(f"not a license id: {token}")
        license_class = _license_id_class(token)
        display = _CANONICAL_LICENSE.get(token.lower(), token)
        known = license_class != "unknown"
        if peek() == "WITH":
            take()
            exception = take()
            if exception.upper() in _SPDX_OPERATORS or not _LICENSE_ID.fullmatch(exception):
                raise ValueError(f"not a license exception: {exception}")
            if license_class == "strong-copyleft" and exception.lower() in _LINKING_EXCEPTIONS:
                license_class = "weak-copyleft"
            display = f"{display} WITH {exception}"
        return display, license_class, known, False

    try:
        display, license_class, known, _compound = expression(0)
    except ValueError:
        return None
    if position != len(tokens):
        return None
    return display, license_class, known


def _license_name(text) -> tuple | None:
    """(display, class) for a license written in words or as SPDX, or None."""
    if not isinstance(text, str) or not text.strip():
        return None
    named = _LICENSE_NAMES.get(" ".join(text.lower().split()))
    if named:
        return named, _license_id_class(named)
    parsed = _spdx(text)
    if parsed and parsed[2]:
        return _short(parsed[0]), parsed[1]
    return None


def _one_license(text: str) -> tuple:
    """(display, class) for one declared license string, whatever its shape."""
    text = text.strip()
    if text.upper().startswith("SEE LICENSE IN"):
        return _short(text), "proprietary"
    parsed = _spdx(text)
    if parsed:
        return _short(parsed[0]), parsed[1]
    return _license_name(text) or (_short(text), "unknown")


def _any_of(found: list) -> tuple:
    """Several declared licenses the user may choose between, as one OR."""
    if not found:
        return None, "unknown"
    parts = [(display, license_class, True, bool(re.search(r" (AND|OR) ", display)))
             for display, license_class in found]
    display, license_class, _known, _compound = _combine_licenses(parts, "OR")
    return _short(display), license_class


def _npm_license(version_meta: dict) -> tuple:
    """(display, class) from package.json: `license`, else the legacy
    `licenses[]`, several read as OR. (None, "unknown") when none is declared."""
    value = version_meta.get("license")
    if isinstance(value, dict):
        value = value.get("type")
    if isinstance(value, str) and value.strip():
        return _one_license(value)
    entries = version_meta.get("licenses")
    found = []
    for entry in entries if isinstance(entries, list) else []:
        name = _text(entry)
        if name and name.strip():
            found.append(_one_license(name))
    return _any_of(found)


def _pypi_license(info: dict) -> tuple:
    """(display, class) from PyPI metadata, first answer wins:

    1. the PEP 639 `license_expression`;
    2. a `license` field of at most 80 characters that parses as SPDX with
       every id recognised;
    3. the license classifiers, several read as OR;
    4. a short `license` field that names a license in words;
    5. otherwise unknown, shown as the field's first line.

    (None, "unknown") when nothing at all is declared.
    """
    expression = _text(info.get("license_expression"))
    if expression:
        parsed = _spdx(expression)
        return (_short(parsed[0]), parsed[1]) if parsed else (_short(expression), "unknown")
    declared = _text(info.get("license"))
    declared = declared.strip() if declared else None
    short = declared if declared and len(declared) <= _LICENSE_DISPLAY_MAX else None
    if short:
        parsed = _spdx(short)
        if parsed and parsed[2]:
            return _short(parsed[0]), parsed[1]
    found = []
    for classifier in info.get("classifiers") or []:
        if not isinstance(classifier, str) or not classifier.startswith("License ::"):
            continue
        name = classifier.split("::")[-1].strip()
        if name and name != "OSI Approved":
            entry = _license_name(name) or (_short(name), "unknown")
            if entry not in found:
                found.append(entry)
    if found:
        return _any_of(found)
    if short:
        return _license_name(short) or (_short(short), "unknown")
    if declared:
        first = next((line for line in declared.splitlines() if line.strip()), declared)
        return _short(first), "unknown"
    return None, "unknown"


# ---------------------------------------------------------------------------
# An unpinned request resolves past an unsigned fresh release
# ---------------------------------------------------------------------------

_NPM_STABLE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_PYPI_STABLE = re.compile(r"\d+(?:\.\d+)*(?:\.post\d+)?")


def _stable_key(ecosystem: str, version: str):
    """A comparable key for a final release, or None (prerelease, unparseable)."""
    if ecosystem == "npm":
        match = _NPM_STABLE.fullmatch(version)
        return tuple(int(part) for part in match.groups()) if match else None
    if not _PYPI_STABLE.fullmatch(version):
        return None
    head, _, post = version.partition(".post")
    parts = [int(part) for part in head.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()  # 1.0 == 1.0.0
    return (tuple(parts), int(post) if post else -1)


def _cooled(ecosystem: str, latest: str, published: dict, attested: bool,
            now: datetime | None = None):
    """(version to review, cooldown record or None) for an unpinned request.

    The latest release stands when it is at least FRESH_VERSION_DAYS old,
    when it carries a provenance attestation, or when its date is unknown.
    Otherwise the answer is the highest final release ranked at or below it
    that is at least that old. `published` maps a candidate version to its
    publish time; the caller leaves out what must never be chosen (deprecated,
    yanked). With no such release the latest stands and the vetter and the
    human judge it.

    A days-old unsigned release asks the human a question they cannot answer.
    Compromised releases of established packages (chalk and debug, September
    2025) came from the real
    maintainer's account with changes inside existing files, and were pulled
    within hours, so age is the signal a release diff cannot replace.
    """
    now = now or datetime.now(timezone.utc)
    age = _age_days(published.get(latest), now)
    ceiling = _stable_key(ecosystem, latest)
    if attested or age is None or age >= FRESH_VERSION_DAYS:
        return latest, None
    # A latest that does not rank (a prerelease under the latest tag, a
    # PyPI epoch) is chosen by whoever publishes it; it gets no ceiling, so the
    # highest settled final release is picked instead.
    best, best_key = None, None
    for version, stamp in published.items():
        key = _stable_key(ecosystem, version)
        days = _age_days(stamp, now)
        if key is None or days is None or days < FRESH_VERSION_DAYS or (
                ceiling is not None and key > ceiling):
            continue
        if best_key is None or key > best_key:
            best, best_key = version, key
    if best is None:
        return latest, None
    return best, {"latest": latest, "latest_age_days": age, "chosen": best,
                  "min_age_days": FRESH_VERSION_DAYS}


def _cooldown_unavailable_signal(reason: str, version: str) -> str:
    """The risk signal when the cool-down could not run."""
    return (f"cool-down unavailable ({reason}): {version} is reviewed "
            f"without checking it is at least {FRESH_VERSION_DAYS} days old")


def _settled_release(ecosystem: str, version: str, published: dict, now=None) -> str | None:
    """The newest final release ranked at or below `version` that is at least
    FRESH_VERSION_DAYS old, or None: what a fresh release is compared with.

    Never simply the previous release. An attacker who controls an account can
    publish two releases an hour apart, and the first would vouch for the
    second. The ranking is the cool-down's, without its attestation shortcut.
    """
    pick, record = _cooled(ecosystem, version, published, False, now=now)
    return pick if record else None


# ---------------------------------------------------------------------------
# npm release continuity: a fresh release against its settled baseline
# ---------------------------------------------------------------------------

def _attested(version_meta) -> bool:
    dist = version_meta.get("dist") if isinstance(version_meta, dict) else None
    return isinstance(dist, dict) and isinstance(dist.get("attestations"), dict) \
        and bool(dist["attestations"])


def _publisher_identity(version_meta) -> tuple | None:
    """Who published a version, as the packument records it.

    A trusted-publisher release is identified by its provider and OIDC
    configuration, an account release by the account name. npm wrote the
    configuration id with an `oidc:` prefix on older records and without it on
    newer ones, so the prefix is dropped; the approver and the email are not
    part of the identity.
    """
    user = version_meta.get("_npmUser") if isinstance(version_meta, dict) else None
    if not isinstance(user, dict):
        name = _text(user)
        return ("account", name) if name else None
    trusted = user.get("trustedPublisher")
    if isinstance(trusted, dict) and (trusted.get("id") or trusted.get("oidcConfigId")):
        config = trusted.get("oidcConfigId")
        config = config.removeprefix("oidc:") if isinstance(config, str) else None
        return ("trusted", str(trusted.get("id") or ""), config)
    name = user.get("name")
    return ("account", name) if isinstance(name, str) and name else None


def _trusted_publisher(version_meta) -> str | None:
    """The provider of an npm trusted-publishing release (`github`, `gitlab`),
    or None for an account release.

    The registry records this identity when the package's own maintainers
    configured OIDC publishing for it; a stolen token cannot produce it."""
    identity = _publisher_identity(version_meta)
    if not identity or identity[0] != "trusted":
        return None
    return identity[1] or "oidc"


def _known_publisher(evidence: dict, provenance) -> bool:
    """The npm publisher criterion: a listed maintainer published the version,
    or it carries a provenance attestation, or it came through trusted
    publishing."""
    publisher = evidence.get("publisher")
    attested = isinstance(provenance, dict) and bool(provenance.get("attested"))
    return bool(publisher) and (publisher in (evidence.get("maintainers") or [])
                                or attested or bool(evidence.get("trusted_publisher")))


def _trusted_publisher_record(version_meta) -> tuple | None:
    """The trusted-publishing configuration that released a version, in full,
    or None unless the record names both its provider and its configuration.

    The registry writes `_npmUser.trustedPublisher` as `{"id": "github",
    "oidcConfigId": "<uuid>"}`; older records prefix the configuration id with
    `oidc:`, which is dropped. Any other key in the record is kept as given, so
    two records match only when everything in them does. The configuration
    is what the package's own maintainers set up: it binds publishing to one
    repository and workflow. A stolen token publishes as an account, never
    through it, even with a provenance attestation from a repository the
    attacker controls. Stricter than `_publisher_identity`, which also reads
    a record that names only one of the two: this is the comparison a fresh
    release must pass.
    """
    user = version_meta.get("_npmUser") if isinstance(version_meta, dict) else None
    record = user.get("trustedPublisher") if isinstance(user, dict) else None
    if not isinstance(record, dict):
        return None
    provider, config = record.get("id"), record.get("oidcConfigId")
    if not (isinstance(provider, str) and provider and isinstance(config, str)):
        return None
    config = config.removeprefix("oidc:")
    if not config:
        return None
    rest = tuple(sorted((key, json.dumps(value, sort_keys=True)) for key, value in record.items()
                        if key not in ("id", "oidcConfigId")))
    return provider, config, rest


def _repository_key(version_meta) -> str | None:
    """The repository a version itself declares, normalised for comparison:
    a GitHub repository as `github.com/owner/repo` in lower case (GitHub
    ignores case) whatever shape it was declared in; any other URL without a
    `git+` prefix, a `.git` suffix or a trailing slash. None when the version
    declares none; the packument-level fallback is not read."""
    value = _repository_from(version_meta.get("repository")) if isinstance(version_meta, dict) else None
    if value is None:
        return None
    located = _github_repo(value, shorthand=True)
    if located is not None:
        return f"github.com/{located[0]}/{located[1]}".lower()
    text = value.strip().removeprefix("git+").rstrip("/").removesuffix(".git")
    return text or None


# What npm runs when it installs a registry tarball. `prepare` joins them for
# a package that builds native code (`gypfile`).
_INSTALL_LIFECYCLE = ("preinstall", "install", "postinstall")


def _install_scripts(version_meta) -> dict:
    """{lifecycle key: command} npm runs for a registry tarball. A binding.gyp
    with no install script is npm's implicit `node-gyp rebuild`."""
    scripts = version_meta.get("scripts") if isinstance(version_meta.get("scripts"), dict) else {}
    found = {key: scripts[key] for key in _INSTALL_LIFECYCLE if key in scripts}
    if version_meta.get("gypfile"):
        found.setdefault("install", "node-gyp rebuild")
        if "prepare" in scripts:
            found["prepare"] = scripts["prepare"]
    return found


def _changed_install_scripts(current, base) -> list:
    """Lifecycle keys new in `current` or whose command changed, and `gypfile`
    when the native build was switched on or off."""
    mine, theirs = _install_scripts(current), _install_scripts(base)
    changed = [key for key, command in mine.items() if key not in theirs or theirs[key] != command]
    if bool(current.get("gypfile")) != bool(base.get("gypfile")):
        changed.append("gypfile")
    return sorted(changed)


def _dependency_groups(version_meta) -> dict:
    """{group: {name: spec}} for everything npm installs with a version.

    `optionalDependencies` is read into `dependencies`, overriding an entry of
    the same name, as npm reads them. `peerDependencies` is its own group (npm
    7 and later install peers). The bundled names, under either spelling, are
    a group whose spec is `bundled`; `true` bundles every dependency and reads
    as `*`. A field of any other shape is kept whole under `(malformed)`, so
    a change to it still counts.
    """
    def entries(value) -> dict:
        if value is None:
            return {}
        if isinstance(value, dict):
            return {name: spec for name, spec in value.items() if isinstance(name, str)}
        return {"(malformed)": value}

    dependencies = entries(version_meta.get("dependencies"))
    dependencies.update(entries(version_meta.get("optionalDependencies")))
    bundle = version_meta.get("bundleDependencies")
    if bundle is None:
        bundle = version_meta.get("bundledDependencies")
    if bundle is True:
        bundled = {"*": "bundled"}
    elif isinstance(bundle, list):
        bundled = {name: "bundled" for name in bundle if isinstance(name, str)}
    else:
        bundled = entries(bundle) if bundle not in (None, False) else {}
    return {"dependencies": dependencies, "peerDependencies": entries(version_meta.get("peerDependencies")),
            "bundleDependencies": bundled}


# A version, a range or a dist-tag: what npm resolves from the registry under
# the dependency's own name. Anything with `/`, `:`, `#`, `@` or `\` is a URL,
# an `npm:` alias, git or a github shorthand, `file:`, `link:`,
# `workspace:` or a path; a leading `.` or a tarball suffix is a path too.
_REGISTRY_SPEC = re.compile(r"[A-Za-z0-9 .*^~<>=|+_-]*")
_TARBALL_SPEC = re.compile(r"\.(?:tgz|tar\.gz|tar)$", re.IGNORECASE)


def _registry_spec(spec) -> bool:
    """True for a spec npm fetches from the registry under the same name."""
    if not isinstance(spec, str):
        return False
    text = spec.strip()
    return bool(_REGISTRY_SPEC.fullmatch(text)) and not text.startswith(".") \
        and not _TARBALL_SPEC.search(text)


def _dependency_changes(current, base) -> tuple:
    """(new names, changed entries, kind) of a fresh release against its baseline.

    A name is new when no install-time group of the baseline has it. An entry,
    `group:name`, is changed when that group of the baseline lacks the name or
    holds another spec string for it; every new name is a changed entry too.
    A removed name is neither.

    `kind` is `none` with no changed entry; `registry-bumps` when every change
    swaps one registry spec for another under an existing name (`^4.1.0` to
    `^4.2.0`, `4.63.5` to `4.63.6`, a name moved between groups with a
    registry spec), which is the same package from the same registry; and
    `new-or-nonregistry` for a new name, a newly bundled name, or a change
    whose old or new spec is anything else (`_registry_spec`): a URL, an
    `npm:` alias, git, a github shorthand, `file:`, `link:`, a tarball path,
    `workspace:`.
    """
    mine, theirs = _dependency_groups(current), _dependency_groups(base)
    known = {name for group in ("dependencies", "peerDependencies") for name in theirs[group]}
    new = sorted({name for group in ("dependencies", "peerDependencies") for name in mine[group]} - known)
    changed, other = [], False
    for group, specs in mine.items():
        for name, spec in specs.items():
            before = theirs[group].get(name, theirs["dependencies"].get(name, theirs["peerDependencies"].get(name)))
            if name in theirs[group] and theirs[group][name] == spec:
                continue
            changed.append(f"{group}:{name}")
            if name in new or group == "bundleDependencies" or not (
                    _registry_spec(spec) and _registry_spec(before)):
                other = True
    kind = "new-or-nonregistry" if other or new else "registry-bumps" if changed else "none"
    return new, sorted(changed), kind


def _release_continuity(versions: dict, version: str, baseline) -> dict:
    """What changed between a fresh npm release and its settled baseline.

    Every fact comes from the packument already in hand. With no baseline the
    comparison fields are null: there is nothing to compare with.
    """
    current = versions.get(version) if isinstance(versions.get(version), dict) else {}
    base = versions.get(baseline) if baseline is not None else None
    if not isinstance(base, dict):
        return {"baseline": None, "attested": _attested(current), "baseline_attested": None,
                "same_publisher": None, "same_trusted_publisher": None, "same_repository": None,
                "new_install_scripts": None, "new_dependencies": None, "changed_dependencies": None,
                "dependency_changes_kind": None}
    mine = _publisher_identity(current)
    trusted = _trusted_publisher_record(current)
    repository = _repository_key(current)
    new, changed, kind = _dependency_changes(current, base)
    return {
        "baseline": baseline,
        "attested": _attested(current),
        "baseline_attested": _attested(base),
        "same_publisher": mine is not None and mine == _publisher_identity(base),
        "same_trusted_publisher": trusted is not None and trusted == _trusted_publisher_record(base),
        "same_repository": repository is not None and repository == _repository_key(base),
        "new_install_scripts": _changed_install_scripts(current, base),
        "new_dependencies": new,
        "changed_dependencies": changed,
        "dependency_changes_kind": kind,
    }


def continuity_holds(continuity) -> bool:
    """A fresh release that continues its settled baseline. Every one of:

    - both it and the baseline came through the same trusted-publishing
      configuration (`_trusted_publisher_record`); an account publish never
      qualifies, whoever the account is;
    - it carries a provenance attestation;
    - it declares the same repository as the baseline;
    - no dependency is new, newly bundled, or given a spec that is not a
      registry version, range or tag (`_dependency_changes`); a registry
      version bump of an existing dependency is allowed;
    - no install-time script is new or changed, and the native build was not
      switched on or off.

    Its age is then not held against it; the cool-down and the OSV re-check
    of an approved fresh version still apply. A record missing any of these
    fields (one written before they existed) never holds."""
    return (isinstance(continuity, dict) and continuity.get("baseline") is not None
            and continuity.get("attested") is True
            and continuity.get("same_publisher") is True
            and continuity.get("same_trusted_publisher") is True
            and continuity.get("same_repository") is True
            and continuity.get("new_install_scripts") == []
            and continuity.get("new_dependencies") == []
            and isinstance(continuity.get("changed_dependencies"), list)
            and continuity.get("dependency_changes_kind") in ("none", "registry-bumps"))


# What a review of a package whose full packument is over MAX_BODY_BYTES
# cannot know, said as a risk signal and as an unmet criterion.
HISTORY_TOO_LARGE = ("registry history too large to read: package age, version age and "
                     "release count unknown")


_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$")
_PARTIAL = re.compile(r"^v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-[0-9A-Za-z.\-]+)?$")


def _stable_triple(version):
    """(major, minor, patch) of a final release, None for a prerelease or anything else."""
    match = _SEMVER.match(version) if isinstance(version, str) else None
    if not match or "-" in version.split("+", 1)[0]:
        return None
    return tuple(int(part) for part in match.groups())


def _partial(text):
    """(major, minor, patch) with None for a wildcard or a missing part, or False if not a version."""
    match = _PARTIAL.match(text.strip())
    if not match:
        return False
    parts = tuple(None if g is None or g in "xX*" else int(g) for g in match.groups())
    if parts[0] is None:
        return (None, None, None)
    if parts[1] is None:
        return (parts[0], None, None)
    return parts if parts[2] is not None else (parts[0], parts[1], None)


def _comparators(token):
    """[(op, (major, minor, patch))] for one npm range token (^, ~, a bare or x-range, an operator),
    or None when it is not one this reader knows."""
    token = token.strip()
    if token in ("", "*", "x", "X"):
        return []
    op = ""
    for candidate in ("^", "~", ">=", "<=", ">", "<", "="):
        if token.startswith(candidate):
            op, token = candidate, token[len(candidate):].strip()
            break
    part = _partial(token)
    if part is False:
        return None
    major, minor, patch = part
    if major is None:
        return [] if op in ("", "=", "^", "~", ">=", "<=") else None
    low = (major, minor or 0, patch or 0)
    if op == "^":
        if major > 0 or minor is None:
            high = (major + 1, 0, 0)
        elif minor > 0 or patch is None:
            high = (0, minor + 1, 0)
        else:
            high = (0, 0, patch + 1)
        return [(">=", low), ("<", high)]
    if op == "~":
        high = (major + 1, 0, 0) if minor is None else (major, minor + 1, 0)
        return [(">=", low), ("<", high)]
    if op in ("", "="):
        if patch is not None:
            return [("=", low)]
        high = (major + 1, 0, 0) if minor is None else (major, minor + 1, 0)
        return [(">=", low), ("<", high)]
    if op == ">":
        if patch is not None:
            return [(">", low)]
        return [(">=", (major + 1, 0, 0) if minor is None else (major, minor + 1, 0))]
    if op == "<=":
        if patch is not None:
            return [("<=", low)]
        return [("<", (major + 1, 0, 0) if minor is None else (major, minor + 1, 0))]
    return [(op, low)]  # >= and <


def npm_range_admits(spec, version):
    """True or False: does the npm range `spec` admit the final release `version`; None when the
    range is not one this reader knows (a tag, a URL, an alias): the caller then does not narrow."""
    if not isinstance(spec, str):
        return None
    triple = _stable_triple(version)
    if triple is None:
        return False
    for alternative in spec.split("||"):
        alternative = re.sub(r"\s+-\s+", " - ", alternative.strip())
        if " - " in alternative:
            low, _, high = alternative.partition(" - ")
            first, second = _partial(low), _partial(high)
            if first is False or second is False or first[0] is None:
                return None
            comparators = [(">=", (first[0], first[1] or 0, first[2] or 0))]
            if second[0] is not None:
                if second[2] is not None:
                    comparators.append(("<=", second))
                elif second[1] is not None:
                    comparators.append(("<", (second[0], second[1] + 1, 0)))
                else:
                    comparators.append(("<", (second[0] + 1, 0, 0)))
        else:
            comparators = []
            joined = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", alternative)
            for token in joined.split():
                found = _comparators(token)
                if found is None:
                    return None
                comparators += found
            if not joined.split():
                found = _comparators("")
                comparators += found or []
        if all({">=": triple >= bound, ">": triple > bound, "<=": triple <= bound, "<": triple < bound,
                "=": triple == bound}[op] for op, bound in comparators):
            return True
    return False


def _vet_npm(request, mandatory):
    """(version, evidence, provenance, risk, repository, continuity, history,
    releases, every) for one npm request. `history` is False when the review could
    not read the package's release history (`_vet_npm_version_document`), and
    `releases` (version -> publish time, deprecated releases left out) and
    `every` (version -> {at, deprecated}, every release) are then None; the
    fix of a serious advisory is looked up in them (`fix_evidence`)."""
    encoded = urllib.parse.quote(request.display_name, safe="@")
    try:
        meta = _mandatory_json(f"{store_registry(request)}/{encoded}")
    except ResponseTooLarge:
        return _vet_npm_version_document(request, mandatory, encoded)
    mandatory["registry"]["ok"] = True
    if meta is None:
        mandatory["registry"]["exists"] = False
        raise HardDeny(f"package '{request.display_name}' does not exist on registry.npmjs.org")
    mandatory["registry"]["exists"] = True
    version = request.exact_version or (meta.get("dist-tags") or {}).get("latest")
    if not version:
        raise HardDeny(f"could not resolve a latest version for '{request.display_name}'")
    versions = meta.get("versions") or {}
    times = meta.get("time") or {}
    cooldown = None
    cooldown_unavailable = None
    # A range (`^15.0.12`) is reviewed at the newest release it admits, not at `latest`, which the
    # install will not take.
    admitted = None
    if not request.exact_version and request.requested_spec:
        verdicts = {v: npm_range_admits(request.requested_spec, v) for v in versions}
        if any(verdict is None for verdict in verdicts.values()) or not verdicts:
            pass  # not a range this reader knows (a tag, an alias): the latest stands, as before
        else:
            admitted = {v for v, ok in verdicts.items() if ok}
            if not admitted:
                raise HardDeny(f"no release of '{request.display_name}' satisfies the range "
                               f"{request.requested_spec}")
            version = max(admitted, key=_stable_triple)
    if not request.exact_version and isinstance(versions.get(version), dict):
        dist = versions[version].get("dist")
        attested = isinstance(dist, dict) and isinstance(dist.get("attestations"), dict) \
            and bool(dist["attestations"])
        if not attested and _parse_iso(times.get(version)) is None:
            # An undated, unattested latest stands, and the report says the
            # cool-down could not judge it.
            cooldown_unavailable = f"the registry lists no publish time for {version}"
        candidates = {v: times.get(v) for v, m in versions.items()
                      if isinstance(m, dict) and not m.get("deprecated")
                      and (admitted is None or v in admitted)}
        candidates[version] = times.get(version)
        version, cooldown = _cooled("npm", version, candidates, attested)
    version_meta = versions.get(version)
    if version_meta is None:
        raise HardDeny(f"version {version} of '{request.display_name}' does not exist on registry.npmjs.org")
    # A version under a week old, however it was chosen, is compared with the
    # newest release at least a week old.
    now = _utcnow()
    age = _age_days(times.get(version), now)
    settled, continuity = None, None
    if age is not None and age < FRESH_VERSION_DAYS and isinstance(version_meta, dict):
        candidates = {v: times.get(v) for v, m in versions.items()
                      if isinstance(m, dict) and not m.get("deprecated")}
        candidates[version] = times.get(version)
        settled = _settled_release("npm", version, candidates, now=now)
        continuity = _release_continuity(versions, version, settled)
    evidence, provenance, risk, repository = _npm_evidence(
        meta, version, version_meta, versions, times, cooldown, cooldown_unavailable, settled)
    releases = {v: times.get(v) for v, m in versions.items()
                if isinstance(m, dict) and not m.get("deprecated")}
    # Every release with its date and deprecation, for the line notice of `fix_evidence`.
    every = {v: {"at": times.get(v), "deprecated": bool(m.get("deprecated"))}
             for v, m in versions.items() if isinstance(m, dict)}
    return version, evidence, provenance, risk, repository, continuity, True, releases, every


def _vet_npm_version_document(request, mandatory, encoded):
    """The review of a package whose full packument is over MAX_BODY_BYTES
    (@prisma/client's is 68.5 MB), from the one version's document.

    The version is the one named, or for an unpinned request the `latest`
    dist-tag. That document carries the publisher, the maintainers, the
    repository, scripts, dependencies, the license and the attestation, but
    no release history: package age, version age, release count, the settled
    release and the cool-down are unknown, and a risk signal says so. The
    caller never lets such a review be established.
    """
    registry = store_registry(request)
    version = request.exact_version
    cooldown_unavailable = None
    if not version:
        tags = _mandatory_json(f"{registry}/-/package/{encoded}/dist-tags")
        if not isinstance(tags, dict):
            raise ProviderError(f"{registry}/-/package/{encoded}/dist-tags: no dist-tags for a "
                                "package whose packument exists")
        version = tags.get("latest")
        if not isinstance(version, str) or not version:
            raise HardDeny(f"could not resolve a latest version for '{request.display_name}'")
        cooldown_unavailable = "the registry history is too large to read"
    url = f"{registry}/{encoded}/{urllib.parse.quote(version, safe='')}"
    version_meta = _mandatory_json(url)
    mandatory["registry"]["ok"] = True
    mandatory["registry"]["exists"] = True
    if version_meta is None:
        raise HardDeny(f"version {version} of '{request.display_name}' does not exist on registry.npmjs.org")
    if not isinstance(version_meta, dict) or version_meta.get("version") != version:
        raise ProviderError(f"{url}: the registry answered with another version's document")
    evidence, provenance, risk, repository = _npm_evidence(
        version_meta, version, version_meta, None, {}, None, cooldown_unavailable, None)
    risk.insert(0, HISTORY_TOO_LARGE)
    return version, evidence, provenance, risk, repository, None, False, None, None


def _npm_evidence(meta, version, version_meta, versions, times, cooldown, cooldown_unavailable,
                  settled):
    """(evidence, provenance, risk, repository) from one version's metadata.

    `meta` is the packument (or, without one, the version document itself),
    `versions` and `times` its history (None and {} when it could not be
    read)."""
    scripts = version_meta.get("scripts") or {}
    # Only what npm runs when it installs a registry tarball. `prepare` and
    # `prepack` run on pack, publish, a git install or a local install in the
    # package's own checkout; a git source is refused outright. Counting them
    # would send packages to the vetter and the human for code that never runs
    # here. A binding.gyp with no install script is the opposite: npm runs
    # `node-gyp rebuild`.
    lifecycle = [
        f"{key}: {value}"
        for key, value in scripts.items()
        if key in ("preinstall", "install", "postinstall")
    ]
    if version_meta.get("gypfile") and "install" not in scripts:
        lifecycle.append("install: node-gyp rebuild (implicit, binding.gyp)")
    # Everything below comes from the packument already in hand: no extra
    # request, so the review's call budget is untouched.
    dist = version_meta.get("dist") if isinstance(version_meta.get("dist"), dict) else {}
    attestations = dist.get("attestations")
    published = [times.get(v) for v in versions or () if _parse_iso(times.get(v))]
    license_display, license_class = _npm_license(version_meta)
    evidence = {
        "package_created_at": times.get("created"),
        "version_published_at": times.get(version),
        "last_published_at": max(published) if published else None,
        "repository_url": _repository_display(
            _repository_from(version_meta.get("repository") or meta.get("repository")), shorthand=True),
        "maintainers": [
            m.get("name") for m in (meta.get("maintainers") or []) if isinstance(m, dict) and m.get("name")
        ],
        "publisher": _text(version_meta.get("_npmUser")),
        "trusted_publisher": _trusted_publisher(version_meta),
        "install_scripts": lifecycle,
        "deprecated": _text(version_meta.get("deprecated")),
        "license": license_display,
        "license_class": license_class,
        "dependency_count": _count(version_meta.get("dependencies") or {}),
        "release_count": _count(versions),
        "integrity": _text(dist.get("integrity")),
        "artifacts": _npm_sha1_artifacts(dist),
        "distribution": None,
        "npm_weekly_downloads": None,
        "cooldown": cooldown,
        "cooldown_unavailable": cooldown_unavailable,
        "settled_release": settled,
    }
    provenance = {
        "attested": isinstance(attestations, dict) and bool(attestations),
        "url": _text((attestations or {}).get("url")) if isinstance(attestations, dict) else None,
    }
    risk = []
    if cooldown_unavailable:
        risk.append(_cooldown_unavailable_signal(cooldown_unavailable, version))
    if lifecycle:
        risk.append("package declares npm lifecycle/install scripts")
    repository = version_meta.get("repository") or meta.get("repository")
    return evidence, provenance, risk, repository


# ---------------------------------------------------------------------------
# The reputation tier (npm)
# ---------------------------------------------------------------------------

# First path segments on github.com that are pages, not an owner.
_GITHUB_NOT_OWNERS = frozenset({
    "sponsors", "orgs", "users", "settings", "marketplace", "topics", "features", "apps",
    "collections", "about", "pricing", "login", "search",
})
_NPM_SHORTHAND = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _github_repo(url, shorthand: bool = False) -> tuple | None:
    """(owner, repo) for a repository on github.com, else None.

    Takes the shapes registries carry: `git+https://…/repo.git`,
    `git@github.com:owner/repo`, `ssh://`, a `#branch` or `?query` suffix, a
    deeper path such as `/issues` or `/tree/main/pkg`, and npm's
    `github:owner/repo`. With `shorthand`, npm's bare `owner/repo` too.
    """
    if not isinstance(url, str):
        return None
    text = url.strip().split("#", 1)[0].split("?", 1)[0]
    if text.startswith("github:"):
        text = "github.com/" + text[len("github:"):]
    elif shorthand and _NPM_SHORTHAND.fullmatch(text):
        text = "github.com/" + text
    for prefix in ("git+", "git://", "ssh://", "https://", "http://", "git@"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    text = text.replace("github.com:", "github.com/", 1)
    if text.startswith("www."):
        text = text[4:]
    if not text.startswith("github.com/"):
        return None
    parts = text[len("github.com/"):].split("/")
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not (owner and repo and _SAFE_SEGMENT.fullmatch(owner) and _SAFE_SEGMENT.fullmatch(repo)):
        return None
    if owner in (".", "..") or repo in (".", "..") or owner.lower() in _GITHUB_NOT_OWNERS:
        return None
    return owner, repo


def _repository_display(value, shorthand: bool = False) -> str | None:
    """The declared repository as the report records it: a GitHub repository
    as `https://github.com/owner/repo` whatever shape it was declared in, so
    the catalog comparison and the prompt read the same thing; any other
    value unchanged."""
    located = _github_repo(value, shorthand=shorthand)
    if located is not None:
        return f"https://github.com/{located[0]}/{located[1]}"
    return value if isinstance(value, str) and value else None


def _safe_directory(value) -> str | None:
    """A repository-relative directory that is safe to put in a raw URL."""
    if not isinstance(value, str):
        return None
    value = value.strip().removeprefix("./").strip("/")
    if value and _SAFE_PATH.fullmatch(value) and ".." not in value.split("/"):
        return value
    return None


def _workspace_path(root_manifest, name: str) -> str | None:
    """`<dir>/<name>/package.json` from the first `<dir>/*` workspaces pattern."""
    workspaces = root_manifest.get("workspaces") if isinstance(root_manifest, dict) else None
    if isinstance(workspaces, dict):
        workspaces = workspaces.get("packages")
    for pattern in workspaces if isinstance(workspaces, list) else []:
        if isinstance(pattern, str) and pattern.strip().endswith("/*"):
            parent = _safe_directory(pattern.strip()[:-2])
            if parent:
                return f"{parent}/{name.split('/')[-1]}/package.json"
    return None


def _manifest_names_package(name: str, repository, version=None) -> dict:
    """Does a package.json in the declared repository name this package?

    `{"url", "names_package"}`. True when a manifest names it. False only when
    a published manifest the review reached names a DIFFERENT package. None
    when no manifest for it could be read: no GitHub repository, nothing at
    the paths tried, or a failed fetch. A `private` manifest is a workspace
    root or an unpublished build package, so its name says nothing either way.

    At most two fetches on the default branch. With a `repository.directory`,
    that manifest, then the root. Without one, the root, then the one place the
    root points to: its `workspaces` pattern, else `packages/<name>`; and when
    the repository has no root manifest at all, `npm/<name>`, the layout of
    packages that publish per-platform builds from one repository. When those
    give no answer and `version` is known, the release tag is asked, one more
    fetch (`_manifest_at_release_tag`).
    """
    located = _github_repo(_repository_from(repository), shorthand=True)
    if located is None:
        return {"url": None, "names_package": None}
    owner, repo = located
    base = name.split("/")[-1]
    directory = _safe_directory(repository.get("directory") if isinstance(repository, dict) else None)
    path = f"{directory}/package.json" if directory else "package.json"
    tried, url, other = [], None, None
    while path and path not in tried and len(tried) < 2:
        url = f"{GITHUB_RAW_URL}/{owner}/{repo}/HEAD/{path}"
        try:
            manifest = _request_json(url)
        except ProviderError:
            return {"url": url, "names_package": None}
        tried.append(path)
        if isinstance(manifest, dict) and manifest.get("name") == name:
            return {"url": url, "names_package": True}
        if (isinstance(manifest, dict) and isinstance(manifest.get("name"), str)
                and manifest.get("private") is not True and other is None):
            other = url
        if directory:
            path = "package.json"
        elif manifest is None:
            path = f"npm/{name}/package.json"
        else:
            path = _workspace_path(manifest, name) or f"packages/{base}/package.json"
    if other is not None:
        return {"url": other, "names_package": False}
    tagged = _manifest_at_release_tag(name, version, owner, repo, directory)
    return {"url": tagged or url, "names_package": True if tagged else None}


_TAG_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}")


def _manifest_at_release_tag(name: str, version, owner: str, repo: str, directory) -> str | None:
    """The URL of a manifest naming this package at the version's release tag, or None.

    The default branch shows where a project is today. A version pinned years
    ago may have been published from a layout that has since been moved, as
    when a repository became a workspace or a package left it. The tag of the
    release shows the repository as it was then. Asked only when the default
    branch gave no answer, and only for a tag: a tag belongs to the declared
    repository, while a bare commit id can also name a commit in someone
    else's fork of it. It can only confirm: a tag that is missing, or names
    something else, leaves the answer unknown.

    One fetch, counted in REPUTATION_CALLS, at the place the registry's own
    record points to. A package that declares a `repository.directory` lives
    in a repository of several packages, which tag each one as
    `<name>@<version>`; its manifest is read in that directory. A package
    that declares none is the repository's own package, tagged `v<version>`,
    with its manifest at the root.
    """
    if not isinstance(version, str) or not _TAG_VERSION.fullmatch(version):
        return None
    tag, path = ((f"{name}@{version}", f"{directory}/package.json") if directory
                 else (f"v{version}", "package.json"))
    url = f"{GITHUB_RAW_URL}/{owner}/{repo}/refs/tags/{urllib.parse.quote(tag, safe='')}/{path}"
    try:
        manifest = _request_json(url)
    except ProviderError:
        return None
    # A published package is never `private`: a private manifest of that name is a
    # workspace root or a build package that was never released under it.
    return url if (isinstance(manifest, dict) and manifest.get("name") == name
                   and manifest.get("private") is not True) else None


def _edit_distance_le_one(a: str, b: str) -> bool:
    """One insertion, deletion, substitution or adjacent transposition apart."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        if len(diffs) == 1:
            return True
        return (len(diffs) == 2 and diffs[1] == diffs[0] + 1
                and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    index = 0
    while index < len(short) and short[index] == long_[index]:
        index += 1
    return short[index:] == long_[index + 1:]


def _one_edit_apart(a: str, b: str) -> bool:
    """The vetter's D2 shapes: one edit, a separator swap, or a dropped scope."""
    if a == b:
        return False
    if a.split("/")[-1] == b.split("/")[-1] and a.startswith("@") != b.startswith("@"):
        return True
    if re.sub(r"[-_.]", "-", a) == re.sub(r"[-_.]", "-", b):
        return True
    return _edit_distance_le_one(a, b)


def _weekly_downloads(name: str) -> int | None:
    data = _request_json(NPM_DOWNLOADS_URL + urllib.parse.quote(name, safe="@/"))
    if not isinstance(data, dict):
        return None
    value = data.get("downloads")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


_MUTATION_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-_."


def _mutations(name: str, wide: bool = False) -> list:
    """The unscoped one-edit shapes a lookalike is usually built from.

    Deletions, adjacent transpositions, separator swaps and the dropped
    scope: the shapes an attacker registers, enumerated rather than searched
    for, because the registry search ranks by relevance and can leave out
    `express` when asked about `expresss`. With `wide`,
    insertions and substitutions too -- affordable when the check is a local
    dictionary lookup (PyPI's top list), too many for npm's bulk endpoint,
    where the search results cover those shapes.
    """
    base = name.split("/")[-1] if name.startswith("@") else name
    out = set()
    if name.startswith("@"):
        out.add(base)
    for i in range(len(base)):
        out.add(base[:i] + base[i + 1:])
        if i + 1 < len(base) and base[i] != base[i + 1]:
            out.add(base[:i] + base[i + 1] + base[i] + base[i + 2:])
    for sep, other in (("-", "_"), ("_", "-"), ("-", "."), (".", "-")):
        if sep in base:
            out.add(base.replace(sep, other))
    if wide:
        for i in range(len(base) + 1):
            for char in _MUTATION_ALPHABET:
                out.add(base[:i] + char + base[i:])
                if i < len(base) and base[i] != char:
                    out.add(base[:i] + char + base[i + 1:])
    out.discard(name)
    out.discard(base) if not name.startswith("@") else None
    return sorted(m for m in out if _NPM_UNSCOPED.fullmatch(m))


def _near_names(name: str, own_downloads) -> tuple:
    """Neighbours one edit from `name` on the registry, with their downloads.

    Returns (near_names, lookalike_of). One search call, then one bulk
    downloads call for the unscoped neighbours it returned plus the enumerated
    `_mutations` (the bulk endpoint takes no scoped names, and answers with
    an error entry for a name that does not exist). Raises ProviderError when
    either call fails.
    """
    query = urllib.parse.urlencode({"text": name, "size": NEAR_NAME_SEARCH_SIZE})
    found = _request_json(f"{NPM_SEARCH_URL}?{query}")
    # A missing or malformed answer is "could not check", never "no
    # neighbours" -- the latter silently drops the lookalike criterion.
    if not isinstance(found, dict) or not isinstance(found.get("objects"), list):
        raise ProviderError("npm search returned a malformed response")
    neighbours = []
    for entry in found["objects"]:
        candidate = ((entry or {}).get("package") or {}).get("name") if isinstance(entry, dict) else None
        if isinstance(candidate, str) and candidate not in neighbours and _one_edit_apart(name, candidate):
            neighbours.append(candidate)
    for candidate in _mutations(name):
        if candidate not in neighbours:
            neighbours.append(candidate)
    counts = {}
    unscoped = [n for n in neighbours if _NPM_UNSCOPED.fullmatch(n)][:NEAR_NAME_BULK_LIMIT]
    if unscoped:
        bulk = _request_json(NPM_DOWNLOADS_URL + ",".join(unscoped))
        if isinstance(bulk, dict) and "downloads" in bulk and "package" in bulk:
            bulk = {bulk["package"]: bulk}
        if bulk is None and len(unscoped) == 1:
            bulk = {}  # one name that does not exist: a 404 is the honest answer
        if not isinstance(bulk, dict) or not all(
                isinstance(k, str) and k in unscoped and (v is None or isinstance(v, dict))
                for k, v in bulk.items()):
            raise ProviderError("npm bulk downloads returned a malformed response")
        for candidate, value in bulk.items():
            if value is None or (isinstance(value, dict) and "error" in value and "downloads" not in value):
                continue  # a name that does not exist: null today, an error entry earlier
            downloads = value.get("downloads")
            if not isinstance(downloads, int) or isinstance(downloads, bool):
                raise ProviderError("npm bulk downloads returned a malformed count")
            counts[candidate] = downloads
    # Report what exists: a counted neighbour, or a scoped one the search
    # returned (the bulk endpoint cannot count those).
    near = [
        {"name": n, "weekly_downloads": counts.get(n)}
        for n in neighbours if n in counts or not _NPM_UNSCOPED.fullmatch(n)
    ]
    return near, _lookalike(near, own_downloads, name)


def _lookalike(near: list, own_downloads, name: str = "") -> str | None:
    """The neighbour with LOOKALIKE_DOWNLOAD_RATIO times this package's downloads, if any.

    No own count means no ratio: the neighbours are still reported, but a
    giant cannot be named against an unknown -- with a floor of 100 every
    neighbour of a package like `requests` would look like one. The missing
    count is already an unmet criterion of its own.

    A scoped package with SCOPED_NAME_MIN_WEEKLY_DOWNLOADS of its own is not
    measured against the name left when its scope is dropped: `@iconify/react`
    is not a lookalike of `react`. Nearly every scope has a package named after
    the framework it serves, and the giant's count would mark each of them for
    ever. The other shapes, and a scoped name with few users, are judged as before.
    The count filters noise and is no proof of good faith, since downloads can
    be inflated: such a package is no longer approved alone as a lookalike, and
    it still has to meet every other criterion of the tier or go to the vetter.
    """
    if not isinstance(own_downloads, int) or isinstance(own_downloads, bool):
        return None
    floor = LOOKALIKE_DOWNLOAD_RATIO * max(own_downloads, 1)
    unscoped = name.split("/")[-1] if (name.startswith("@") and "/" in name
                                       and own_downloads >= SCOPED_NAME_MIN_WEEKLY_DOWNLOADS) else None
    giants = [n for n in near if n["weekly_downloads"] is not None and n["weekly_downloads"] >= floor
              and n["name"] != unscoped]
    return max(giants, key=lambda n: n["weekly_downloads"])["name"] if giants else None


# Exceptions a provider answer of the wrong shape raises inside the parsers
# (a list where a dict belongs, an int where a string does, absurd nesting).
_SHAPE_ERRORS = (AttributeError, TypeError, KeyError, IndexError, ValueError, RecursionError)


def _empty_reputation() -> dict:
    return {
        "tier": "unresolved",
        "weekly_downloads": None,
        "manifest": {"url": None, "names_package": None},
        "near_names": [],
        "lookalike_of": None,
        "unmet": [],
        "checked_at": store.utcnow(),
    }


def _shared_unmet(evidence: dict, osv_ids: list, continuity=None) -> list:
    """The criteria both ecosystems read from the report already in hand.

    A version under FRESH_VERSION_DAYS old is a criterion unless `continuity`
    holds (`continuity_holds`): an attested npm release through the same
    trusted-publishing configuration as its settled baseline, from the same
    repository, with no new dependency, no dependency spec that left the
    registry, and no install script new or changed. The license is not a
    criterion; the report shows it as a class instead.
    """
    unmet = []
    package_age = evidence.get("package_age_days")
    if package_age is None or package_age < ESTABLISHED_MIN_AGE_DAYS:
        unmet.append(f"package age {package_age if package_age is not None else 'unknown'} day(s), "
                     f"under {ESTABLISHED_MIN_AGE_DAYS}")
    releases = evidence.get("release_count")
    if releases is None or releases < ESTABLISHED_MIN_RELEASES:
        unmet.append(f"{releases if releases is not None else 'unknown'} release(s), "
                     f"under {ESTABLISHED_MIN_RELEASES}")
    version_age = evidence.get("version_age_days")
    if (version_age is None or version_age < FRESH_VERSION_DAYS) and not (
            version_age is not None and continuity_holds(continuity)):
        unmet.append(f"version age {version_age if version_age is not None else 'unknown'} day(s), "
                     f"under {FRESH_VERSION_DAYS}")
    if evidence.get("deprecated"):
        unmet.append("deprecated on the registry")
    if osv_ids:
        unmet.append(f"{len(osv_ids)} OSV record(s) for this version")
    return unmet


def _downloads_floor(result: dict, unmet: list, downloads, source: str) -> None:
    result["weekly_downloads"] = downloads
    if downloads is None:
        if not unmet:
            unmet.append(f"no weekly download count from {source}")
    elif downloads < ESTABLISHED_MIN_WEEKLY_DOWNLOADS:
        unmet.append(f"weekly downloads {downloads} under {ESTABLISHED_MIN_WEEKLY_DOWNLOADS}")


def _manifest_unmet(result: dict, unmet: list, manifest: dict) -> None:
    """Unknown is never a mismatch: only a manifest that names a different
    package says so; one that could not be read says that instead."""
    result["manifest"] = manifest
    if manifest["names_package"] is None:
        if manifest["url"] is None:
            unmet.append("repository manifest could not be read (no GitHub repository declared)")
        else:
            unmet.append("repository manifest could not be read (none found for this package, "
                         "or the fetch failed)")
    elif not manifest["names_package"]:
        unmet.append("repository manifest names a different package")


def _reputation_npm(name: str, evidence: dict, provenance, osv_ids: list, repository,
                    continuity=None, read_manifest: bool = True, version=None) -> dict:
    """The deterministic reputation block for one npm identity.

    `tier` is `established` only when every criterion below holds; otherwise
    `unresolved`, with `unmet` naming each failed or unavailable check. A
    provider failure here is never a hard finding -- it only leaves the tier
    unresolved, which sends the review to the vetter. Without `read_manifest`
    (a review whose registry history was too large to read, which already
    spent two extra registry calls and can never be established) the
    repository manifest is not fetched; the near-name check still runs.
    """
    result = _empty_reputation()
    unmet = result["unmet"]
    try:
        downloads = _weekly_downloads(name)
    except ProviderError as exc:
        downloads = None
        unmet.append(f"weekly downloads unavailable ({exc})")
    evidence["npm_weekly_downloads"] = downloads
    _downloads_floor(result, unmet, downloads, "the registry")
    if read_manifest:
        _manifest_unmet(result, unmet, _manifest_names_package(name, repository, version))
    try:
        near, lookalike = _near_names(name, downloads)
        result["near_names"], result["lookalike_of"] = near, lookalike
        if lookalike:
            unmet.append(
                f"one edit from '{lookalike}', which has at least "
                f"{LOOKALIKE_DOWNLOAD_RATIO}x its weekly downloads"
            )
    except ProviderError as exc:
        unmet.append(f"near-name check unavailable ({exc})")
    unmet.extend(_shared_unmet(evidence, osv_ids, continuity))
    if evidence.get("install_scripts"):
        unmet.append("declares install scripts")
    publisher = evidence.get("publisher")
    if not publisher:
        unmet.append("publisher not recorded")
    elif not _known_publisher(evidence, provenance):
        unmet.append(f"published by '{publisher}', not a listed maintainer, without provenance "
                     "or trusted publishing")
    if not unmet:
        result["tier"] = "established"
    return result


# --- PyPI ------------------------------------------------------------------

def _pypi_normalise(name: str) -> str:
    """PEP 503: case-folded, runs of `-`, `_` and `.` collapsed to one `-`."""
    return re.sub(r"[-_.]+", "-", name).lower()


_TOP_CACHE: dict = {}
_TOP_LOCK = threading.Lock()


def _reset_caches() -> None:
    """Tests only: forget the per-process top-list fetch."""
    with _TOP_LOCK:
        _TOP_CACHE.clear()


def _pypi_top_list() -> dict:
    """normalised name -> monthly downloads, from the top-15,000 list.

    Fetched once per process and shared by every review in the batch (the
    hook is one process per invocation, so this is one call per install). A
    failure is cached too, so a batch of twenty does not spend twenty
    timeouts on the same outage. Raises ProviderError on failure.
    """
    with _TOP_LOCK:
        if "rows" in _TOP_CACHE:
            return _TOP_CACHE["rows"]
        if "error" in _TOP_CACHE:
            raise ProviderError(_TOP_CACHE["error"])
        try:
            data = _request_json(PYPI_TOP_URL)
        except ProviderError as exc:
            _TOP_CACHE["error"] = str(exc)
            raise
        rows = {}
        for row in (data or {}).get("rows") or []:
            project = row.get("project") if isinstance(row, dict) else None
            count = row.get("download_count") if isinstance(row, dict) else None
            if isinstance(project, str) and isinstance(count, int) and not isinstance(count, bool):
                rows[_pypi_normalise(project)] = count
        if not rows:
            _TOP_CACHE["error"] = f"{PYPI_TOP_URL}: no rows"
            raise ProviderError(_TOP_CACHE["error"])
        _TOP_CACHE["rows"] = rows
        _TOP_CACHE["cutoff"] = min(rows.values())
        return rows


def _pypi_monthly(name: str) -> tuple:
    """(monthly downloads or None, the list's cut-off) for one PyPI name.

    None means the package is not in the top list, so its 30-day count is
    somewhere under the cut-off -- the bound the lookalike ratio then uses.
    Raises ProviderError when the list is unavailable.
    """
    top = _pypi_top_list()
    return top.get(_pypi_normalise(name)), _TOP_CACHE["cutoff"]


# setup.py is parsed, never run, and only up to this size.
_SETUP_PY_MAX_CHARS = 512 * 1024
_PROJECT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _pyproject_name(text) -> tuple:
    """(project name or None, is a uv workspace root) from pyproject.toml text."""
    if not isinstance(text, str):
        return None, False
    try:
        document = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return None, False
    project = document.get("project") if isinstance(document.get("project"), dict) else {}
    tool = document.get("tool") if isinstance(document.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
    declared = project.get("name") or poetry.get("name")
    named = declared.strip() if isinstance(declared, str) and declared.strip() else None
    return named, isinstance(uv.get("workspace"), dict)


def _setup_cfg_name(text) -> str | None:
    """`[metadata] name` from setup.cfg text, when it is a plain name."""
    if not isinstance(text, str):
        return None
    config = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        config.read_string(text)
        value = config.get("metadata", "name", fallback=None)
    except (configparser.Error, ValueError):
        return None
    value = value.strip() if isinstance(value, str) else None
    return value if value and _PROJECT_NAME.fullmatch(value) else None


def _setup_py_name(text) -> str | None:
    """The `name=` of the `setup()` call in setup.py text, read and never run.

    A string literal, or a module-level constant the keyword names
    (`NAME = "PyYAML"` ... `setup(name=NAME)`). Anything computed is None.
    """
    if not isinstance(text, str) or len(text) > _SETUP_PY_MAX_CHARS:
        return None
    try:
        tree = ast.parse(text)
        constants = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        constants[target.id] = node.value.value
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not ((isinstance(func, ast.Name) and func.id == "setup")
                    or (isinstance(func, ast.Attribute) and func.attr == "setup")):
                continue
            for keyword in node.keywords:
                if keyword.arg != "name":
                    continue
                value = keyword.value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    found = value.value
                elif isinstance(value, ast.Name):
                    found = constants.get(value.id)
                else:
                    found = None
                return found if found and _PROJECT_NAME.fullmatch(found) else None
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    return None


def _pyproject_names_package(name: str, repository) -> dict:
    """Does the declared repository's Python build configuration name this package?

    `{"url", "names_package"}`, both names PEP 503-normalised. At most three
    fetches, in order:
    - `pyproject.toml`, by `[project].name` or `[tool.poetry].name`; when it
      names another project, `<name>/pyproject.toml` for a repository that
      holds several;
    - when it names none (a setuptools build, or no file), `setup.cfg`
      `[metadata] name`, then the `setup()` call of `setup.py`.

    False only when pyproject.toml or setup.cfg names a different project. A
    uv workspace root names the workspace, not a package, and a setup.py name
    is read without running the file, so neither can contradict: both leave
    the answer unknown. None when nothing that names a project could be read.
    """
    located = _github_repo(_repository_from(repository))
    if located is None:
        return {"url": None, "names_package": None}
    owner, repo = located
    wanted = _pypi_normalise(name)
    last = {"url": None}

    def fetch(path):
        last["url"] = f"{GITHUB_RAW_URL}/{owner}/{repo}/HEAD/{path}"
        return last["url"], _request_json(last["url"])

    try:
        url, text = fetch("pyproject.toml")
        declared, workspace = _pyproject_name(text)
        if declared is not None:
            if _pypi_normalise(declared) == wanted:
                return {"url": url, "names_package": True}
            nested_url, nested = fetch(f"{name}/pyproject.toml")
            nested_name, _ = _pyproject_name(nested)
            if nested_name is not None and _pypi_normalise(nested_name) == wanted:
                return {"url": nested_url, "names_package": True}
            return {"url": url, "names_package": None if workspace else False}
        url, text = fetch("setup.cfg")
        declared = _setup_cfg_name(text)
        if declared is not None:
            return {"url": url, "names_package": _pypi_normalise(declared) == wanted}
        url, text = fetch("setup.py")
        declared = _setup_py_name(text)
        if declared is not None and _pypi_normalise(declared) == wanted:
            return {"url": url, "names_package": True}
        return {"url": url, "names_package": None}
    except ProviderError:
        return {"url": last["url"], "names_package": None}


def _pypi_near_names(name: str, own_monthly) -> tuple:
    """Neighbours one edit from `name` among the top packages, with monthly downloads.

    No search endpoint and no bulk downloads on PyPI, so the enumerated
    shapes are matched against the cached top list: a giant a lookalike
    rides on is in that list by definition. Raises ProviderError when the
    list is unavailable.
    """
    top = _pypi_top_list()
    wanted = _pypi_normalise(name)
    near = []
    for candidate in _mutations(wanted, wide=True):
        key = _pypi_normalise(candidate)
        if key != wanted and key in top and not any(n["name"] == key for n in near):
            near.append({"name": key, "weekly_downloads": top[key]})
    return near, _lookalike(near, own_monthly)


def _reputation_pypi(name: str, evidence: dict, osv_ids: list, repository, yanked: bool) -> dict:
    """The reputation block for one PyPI identity.

    PyPI records no publisher and no lifecycle scripts, so those two npm
    criteria become: a wheel exists (no setup.py runs on install) and the
    version is not yanked. Downloads are the top list's 30-day count;
    `weekly_downloads` is that count over four, and `near_names[]` carries
    the neighbours' MONTHLY counts, so the lookalike ratio compares month to
    month. A package outside the list has an unknown count under the list's
    cut-off, which is the bound the ratio uses for it.
    """
    result = _empty_reputation()
    unmet = result["unmet"]
    monthly, bound = None, None
    try:
        monthly, cutoff = _pypi_monthly(name)
        bound = monthly if monthly is not None else cutoff
    except ProviderError as exc:
        unmet.append(f"weekly downloads unavailable ({exc})")
    if monthly is None and not unmet:
        unmet.append("not in the top-15,000 list (under its monthly cut-off)")
        result["weekly_downloads"] = None
    else:
        _downloads_floor(result, unmet, monthly // 4 if monthly is not None else None, "the top-15,000 list")
    _manifest_unmet(result, unmet, _pyproject_names_package(name, repository))
    try:
        near, lookalike = _pypi_near_names(name, bound)
        result["near_names"], result["lookalike_of"] = near, lookalike
        if lookalike:
            unmet.append(
                f"one edit from '{lookalike}', which has at least "
                f"{LOOKALIKE_DOWNLOAD_RATIO}x its monthly downloads"
            )
    except ProviderError as exc:
        unmet.append(f"near-name check unavailable ({exc})")
    unmet.extend(_shared_unmet(evidence, osv_ids))
    if evidence.get("distribution") != "wheel":
        unmet.append("no wheel for this version (setup.py may run on install)")
    if yanked:
        unmet.append("version is yanked")
    if not unmet:
        result["tier"] = "established"
    return result


def is_established(report: dict) -> bool:
    """True when the report (or a refreshed view of it) carries an established tier."""
    reputation = (report.get("optional_checks") or {}).get("reputation")
    return isinstance(reputation, dict) and reputation.get("tier") == "established"


# The unmet items that say a check was not made, as `_reputation_npm` and
# `_reputation_pypi` word them: the provider call failed, so nothing was
# learned for or against the package.
_CHECK_UNAVAILABLE = re.compile(r"(?:weekly downloads|near-name check) unavailable \(")


def only_unavailable(unmet) -> bool:
    """True when every unmet item of a tier is a check that could not be made.

    Such a tier did not hold, and nothing is approved on it; but no criterion
    failed either, so asking again is the first thing to do, before the vetter.
    """
    return (isinstance(unmet, list) and bool(unmet)
            and all(isinstance(item, str) and _CHECK_UNAVAILABLE.match(item) for item in unmet))


def _apply_trust(reputation: dict, trust: dict, evidence: dict, risk_signals: list) -> None:
    """What a catalog result does to a tier it did not compute.

    `identity_mismatch` is the one status that suppresses the tier: the
    catalog pins a repository and the registry declares another, which is the
    takeover shape and belongs on the prompt as a risk signal rather than as
    one unmet criterion among five. `expired` and `unavailable` are faults in
    the *catalog*, not claims about the package: they withdraw the shortcut
    and leave the tier the package's own evidence earned. Suppressing it there
    would disable the deterministic tier -- which needs no catalog -- on every
    installed copy the day the bundled seed expires.

    Both repositories reach the human through `repository_id`, so what the
    prompt renders is a validated `https://github.com/owner/repo` and never
    the registry's free text.
    """
    reputation["trust"] = trust
    if trust["status"] != "identity_mismatch":
        return
    reputation["tier"] = "unresolved"
    reputation["unmet"].append(trust["reason"])
    declared = trusted_catalog.repository_id(evidence.get("repository_url"))
    risk_signals.append(
        f"the user trust catalog pins {trust['repository']} for this package and the registry "
        f"declares {declared or 'no usable repository'}"
    )


def _catalog_reputation(trust: dict, request, evidence: dict, provenance, ids: list,
                        pypi_extra, continuity=None) -> dict:
    """Trusted identity replaces popularity research, never release checks."""
    result = _empty_reputation()
    result["trust"] = trust
    unmet = result["unmet"]
    unmet.extend(_shared_unmet(evidence, ids, continuity))
    if request.ecosystem == "npm":
        if evidence.get("install_scripts"):
            unmet.append("declares install scripts")
        if not evidence.get("publisher"):
            unmet.append("publisher not recorded")
        elif not _known_publisher(evidence, provenance):
            unmet.append("publisher is not a listed maintainer and has no provenance "
                         "or trusted publishing")
    else:
        if evidence.get("distribution") != "wheel":
            unmet.append("no wheel for this version (setup.py may run on install)")
        if pypi_extra["yanked"]:
            unmet.append("version is yanked")
    if not unmet:
        result["tier"] = "established"
    return result


# project_urls labels that name the source repository, compared after
# lower-casing and dropping everything but letters and digits, in the order
# they are preferred.
_SOURCE_LABELS = ("source", "sourcecode", "sourcerepository", "repository", "repo", "code", "git",
                  "github", "githubrepository")
_HOME_LABELS = ("homepage", "home")


def _pypi_repository(info: dict) -> str | None:
    """The source repository a PyPI project declares, as the report records it.

    project_urls labels are free text (`Source`, `source`, `Source code`,
    `Code`, `GitHub`, `Repository`...), so they are matched case-insensitively.
    Order:
    1. a source label, whatever its host, by the order of `_SOURCE_LABELS`
       and then as listed. A repository the project says moved off GitHub is
       what the catalog and the manifest check read, never a GitHub link
       left elsewhere on the page;
    2. with no source label, a home page (label or `home_page`) naming a
       GitHub repository;
    3. any other project URL on a GitHub repository (`…/issues`,
       `…/blob/main/CHANGES`), cut to the repository;
    4. the first home page, as given.
    """
    urls = info.get("project_urls") if isinstance(info.get("project_urls"), dict) else {}
    labelled = [(re.sub(r"[^a-z0-9]", "", str(k).lower()), v) for k, v in urls.items()
                if isinstance(v, str) and v.strip()]
    sources = [v for k, v in sorted(((k, v) for k, v in labelled if k in _SOURCE_LABELS),
                                    key=lambda item: _SOURCE_LABELS.index(item[0]))]
    if sources:
        return _repository_display(sources[0]) if _github_repo(sources[0]) else sources[0].strip()
    homes = [v for k, v in labelled if k in _HOME_LABELS]
    home_page = _text(info.get("home_page"))
    if home_page:
        homes.append(home_page)
    for value in homes + [v for _k, v in labelled]:
        if _github_repo(value) is not None:
            return _repository_display(value)
    return homes[0].strip() if homes else None


def _requirement_count(requires_dist) -> int:
    """Requirements an install of the package itself pulls: lines guarded by
    an `extra == ...` marker belong to an optional extra and are not counted."""
    if not isinstance(requires_dist, list):
        return 0
    return sum(1 for line in requires_dist
               if isinstance(line, str) and not re.search(r"\bextra\s*==", line.partition(";")[2]))


def _pypi_candidates(releases: dict) -> dict:
    """A release is dated by its newest live file; a fully yanked
    release is never a candidate. PyPI provenance is not fetched here, so no
    release counts as attested."""
    candidates = {}
    for candidate, files in releases.items():
        live = [f.get("upload_time_iso_8601") for f in files or []
                if isinstance(f, dict) and not f.get("yanked")
                and _parse_iso(f.get("upload_time_iso_8601"))]
        if live:
            candidates[candidate] = max(live)
    return candidates


# ---------------------------------------------------------------------------
# The exact pin a build requirement denial suggests
# ---------------------------------------------------------------------------

# Advice only. The gate never trusts a range (it reviews the exact pin the
# project then declares, and the installer installs exactly that), so a
# suggestion that differed from what a resolver would pick can only cost a
# second look, never install an unreviewed version. Anything this cannot read
# exactly (markers, URLs, pre-release or epoch versions, `===`) gets no
# suggestion.
_BUILD_REQUIREMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?P<extras>\[[A-Za-z0-9._,\s-]*\])?"
    r"\s*\(?(?P<specs>[^;@()]*?)\)?\s*$")
_SPECIFIER = re.compile(r"^\s*(?P<op>~=|==|!=|<=|>=|<|>)\s*(?P<version>\d+(?:\.\d+)*(?:\.\*|\.post\d+)?)\s*$")


def _release_parts(version: str) -> tuple:
    return tuple(int(part) for part in version.partition(".post")[0].split("."))


def _specifier_allows(version: str, op: str, bound: str) -> bool:
    """A final release against one PEP 440 specifier."""
    key, bound_key = _stable_key("pypi", version), None
    if bound.endswith(".*"):
        prefix = _release_parts(bound[:-2])
        parts = _release_parts(version)
        parts += (0,) * max(0, len(prefix) - len(parts))
        matches = parts[:len(prefix)] == prefix
        return matches if op == "==" else not matches if op == "!=" else False
    bound_key = _stable_key("pypi", bound)
    if key is None or bound_key is None:
        return False
    if op == "~=":
        prefix = _release_parts(bound)[:-1]
        return len(_release_parts(bound)) >= 2 and key >= bound_key and \
            _specifier_allows(version, "==", ".".join(map(str, prefix)) + ".*")
    if op == ">":
        # A post-release of the bound itself is not "greater" (PEP 440).
        if key[0] == bound_key[0] and bound_key[1] < 0 <= key[1]:
            return False
        return key > bound_key
    return {"==": key == bound_key, "!=": key != bound_key, ">=": key >= bound_key,
            "<=": key <= bound_key, "<": key < bound_key}[op]


def pypi_project_exists(name):
    """True when `name` is a project on PyPI, False when PyPI says it is not (404), None when that could
    not be found out (offline, an error, a reply of another shape)."""
    try:
        meta = _mandatory_json(f"https://pypi.org/pypi/{_pypi_normalise(name)}/json")
    except (ProviderError, *_SHAPE_ERRORS):
        return None
    return meta is not None


def requirement_specifiers(requirement):
    """([(op, version)], name with extras) of a PyPI requirement string, its environment marker
    dropped; None when a specifier is not one this can judge a final release against (`===`, a
    pre-release or local version, a `.*` wildcard after anything but `==` / `!=`)."""
    if not isinstance(requirement, str):
        return None
    match = _BUILD_REQUIREMENT.match(requirement.split(";", 1)[0])
    if not match:
        return None
    specifiers = []
    for part in [p for p in match.group("specs").split(",") if p.strip()]:
        found = _SPECIFIER.match(part)
        if not found or (found.group("version").endswith(".*") and found.group("op") not in ("==", "!=")):
            return None
        specifiers.append((found.group("op"), found.group("version")))
    return specifiers, match.group("name") + re.sub(r"\s+", "", match.group("extras") or "")


def newest_admitted(versions, requirements):
    """The newest final release among `versions` that every requirement string admits, or None
    (none does, or a requirement cannot be judged). Local, no network: it picks among releases a
    person has already approved."""
    parsed = [requirement_specifiers(text) for text in requirements]
    if any(p is None for p in parsed):
        return None
    admitted = [v for v in versions if _stable_key("pypi", v) is not None
                and all(_specifier_allows(v, op, bound) for specifiers, _n in parsed for op, bound in specifiers)]
    return max(admitted, key=lambda v: _stable_key("pypi", v)) if admitted else None


def suggest_build_pin(requirement: str, registry: str = "https://pypi.org"):
    """(name with extras, version) the denial of an unpinned build requirement
    names, or None.

    The newest final release the requirement's range admits, then the
    cool-down of an unpinned request (`_cooled`): a release under
    FRESH_VERSION_DAYS old gives way to the newest settled one in the range.
    One PyPI call, not retried after a timeout or a reset; an HTTP 429 is
    waited out as for every call, inside the hook's deadline (`_request_json`).
    Any failure is None and the denial says to pin by hand.
    """
    if not isinstance(requirement, str):
        return None
    match = _BUILD_REQUIREMENT.match(requirement)
    if not match:
        return None
    specifiers = []
    for part in [p for p in match.group("specs").split(",") if p.strip()]:
        found = _SPECIFIER.match(part)
        if not found or (found.group("version").endswith(".*") and found.group("op") not in ("==", "!=")):
            return None
        specifiers.append((found.group("op"), found.group("version")))
    name = match.group("name")
    try:
        meta = _request_json(f"{registry}/pypi/{_pypi_normalise(name)}/json")
        releases = meta.get("releases") if isinstance(meta, dict) else None
        if not isinstance(releases, dict):
            return None
        candidates = {version: stamp for version, stamp in _pypi_candidates(releases).items()
                      if _stable_key("pypi", version) is not None
                      and all(_specifier_allows(version, op, bound) for op, bound in specifiers)}
    except (ProviderError, *_SHAPE_ERRORS):
        return None
    if not candidates:
        return None
    latest = max(candidates, key=lambda version: _stable_key("pypi", version))
    pick, _record = _cooled("pypi", latest, candidates, False)
    return name + re.sub(r"\s+", "", match.group("extras") or ""), pick


def _vet_pypi(request, mandatory, python=None, source=None, assume=None):
    """The PyPI review. `python` and `source` are the interpreter the wheels
    are judged against and where it came from (`PYTHON_SOURCES`). When it is
    unknown and the release has only interpreter-specific wheels, `assume`
    (if given) is asked for ((major, minor), source) of the interpreter the
    installer most likely runs."""
    meta = _mandatory_json(f"{request.registry}/pypi/{request.name}/json")
    mandatory["registry"]["ok"] = True
    if meta is None:
        mandatory["registry"]["exists"] = False
        raise HardDeny(f"package '{request.display_name}' does not exist on pypi.org")
    mandatory["registry"]["exists"] = True
    version = request.exact_version or (meta.get("info") or {}).get("version")
    if not version:
        raise HardDeny(f"could not resolve a latest version for '{request.display_name}'")
    cooldown = None
    cooldown_unavailable = None
    if not request.exact_version:
        # The cool-down needs the release history. Without it the latest
        # stands, but the report says so instead of
        # reading like a release that had nothing to cool.
        if not isinstance(meta.get("releases"), dict):
            cooldown_unavailable = "PyPI returned no release history"
        else:
            candidates = _pypi_candidates(meta["releases"])
            if version in candidates:
                version, cooldown = _cooled("pypi", version, candidates, False)
            else:
                cooldown_unavailable = f"PyPI lists no upload time for {version}"
    settled = None
    if request.exact_version and isinstance(meta.get("releases"), dict):
        candidates = _pypi_candidates(meta["releases"])
        if version in candidates:
            pick, record = _cooled("pypi", version, candidates, False)
            settled = pick if record else None
    version_meta = _mandatory_json(f"{request.registry}/pypi/{request.name}/{version}/json")
    if version_meta is None:
        raise HardDeny(f"version {version} of '{request.display_name}' does not exist on pypi.org")
    info = version_meta.get("info") or {}
    urls = [u for u in (version_meta.get("urls") or []) if isinstance(u, dict)]
    # The NEWEST file dates the release. A wheel uploaded yesterday to a
    # two-year-old version is a new artifact and must read as fresh.
    file_times = [u.get("upload_time_iso_8601") for u in urls if _parse_iso(u.get("upload_time_iso_8601"))]
    uploaded = max(file_times) if file_times else None
    repository = _pypi_repository(info)
    # The project document lists every release with its files, so
    # first-upload and release count come for free; the version document's
    # `urls` say whether a wheel exists (an sdist runs setup.py on install).
    releases = meta.get("releases") if isinstance(meta.get("releases"), dict) else {}
    uploads = [
        f.get("upload_time_iso_8601")
        for files in releases.values() if isinstance(files, list)
        for f in files if isinstance(f, dict) and _parse_iso(f.get("upload_time_iso_8601"))
    ]
    live = [u for u in urls if not u.get("yanked")]
    kinds = {u.get("packagetype") for u in live}
    wheels = [u.get("filename") for u in live if u.get("packagetype") == "bdist_wheel"]
    if python is None and assume is not None and wheels \
            and not any(wheel_compatible(name) for name in wheels):
        # Only interpreter-specific wheels, and the project names no Python:
        # judge them against the interpreter the installer here most likely runs.
        python, source = assume()
    source = source if python is not None else None
    if any(wheel_compatible(name, python=python) for name in wheels):
        distribution = "wheel"
    elif "sdist" in kinds and "bdist_wheel" in kinds:
        # Wheels exist, none for this machine -- pip builds the sdist.
        distribution = "sdist-build"
    elif "sdist" in kinds:
        distribution = "sdist-only"
    else:
        distribution = None
    artifacts = sorted({u["digests"]["sha256"] for u in live
                        if isinstance(u.get("digests"), dict)
                        and isinstance(u["digests"].get("sha256"), str)})
    classifiers = [c for c in (info.get("classifiers") or []) if isinstance(c, str)]
    license_display, license_class = _pypi_license(info)
    evidence = {
        "package_created_at": min(uploads) if uploads else None,
        "version_published_at": uploaded,
        "last_published_at": max(uploads) if uploads else None,
        "repository_url": repository,
        "maintainers": [a for a in [info.get("author"), info.get("maintainer")] if a],
        "publisher": None,
        "install_scripts": [],
        "deprecated": _PYPI_INACTIVE if _PYPI_INACTIVE in classifiers else None,
        "license": license_display,
        "license_class": license_class,
        "dependency_count": _requirement_count(info.get("requires_dist")),
        "release_count": _count(releases) if releases else None,
        "integrity": None,
        "distribution": distribution,
        "requires_python": info.get("requires_python"),
        "artifacts": artifacts,
        "cooldown": cooldown,
        "cooldown_unavailable": cooldown_unavailable,
        "settled_release": settled,
        "target_python": f"{python[0]}.{python[1]}" if python else None,
        "target_python_source": source,
    }
    risk = []
    if info.get("yanked"):
        risk.append(f"version {version} is yanked on PyPI: {info.get('yanked_reason') or 'no reason given'}")
    for vuln in version_meta.get("vulnerabilities") or []:
        if isinstance(vuln, dict) and vuln.get("id"):
            risk.append(f"PyPI-reported vulnerability: {vuln['id']}")
    if cooldown_unavailable:
        risk.append(_cooldown_unavailable_signal(cooldown_unavailable, version))
    if distribution == "sdist-only":
        risk.append("sdist only: setup.py may execute on install")
    elif distribution == "sdist-build" and python is None:
        risk.append("no wheel for this platform known to match this project's Python (unknown); "
                    "a source build may run")
    elif distribution == "sdist-build":
        target = f"Python {python[0]}.{python[1]}"
        if source == "path-python3":
            target += " (python3 on PATH; the project names no Python)"
        elif source == "uv-python-find":
            target += " (the interpreter uv finds; the project names no Python)"
        risk.append(f"no wheel for this platform and {target}: pip builds the sdist, "
                    "so setup.py may execute on install")
    if distribution in ("sdist-only", "sdist-build"):
        # The build fetches whatever backend the sdist's own
        # pyproject.toml names, unpinned, and runs it. PyPI's JSON does not
        # carry it and the review never downloads package code, so it is
        # named as unreviewed rather than guessed.
        risk.append("the sdist's build backend (named inside the sdist, which the review does not "
                    "download) is fetched from PyPI and run at install time, unreviewed")
    # PyPI attestations live behind a separate integrity endpoint the review
    # does not call, so provenance is unknown here rather than absent.
    return version, evidence, None, risk, {
        "repository": repository, "yanked": bool(info.get("yanked")),
        # A serious advisory's fix is looked up here: live releases only.
        "releases": _pypi_candidates(releases) if releases else None,
        "every": ({v: {"at": at, "deprecated": False} for v, at in _pypi_candidates(releases).items()}
                  if releases else None)}


def is_fresh_version(report: dict, now: datetime | None = None) -> bool:
    """The version this report reviewed is under FRESH_VERSION_DAYS old.

    False when the report carries no publish date -- the re-check
    is a backstop for the window in which a malicious version is usually
    pulled, and an undated report is not evidence of freshness.
    """
    age = _age_days((report.get("evidence") or {}).get("version_published_at"), now or _utcnow())
    return age is not None and age < FRESH_VERSION_DAYS


def recheck_malware(identity: dict):
    """The OSV query alone, for an already-approved identity.

    Returns the list of MAL-* ids (empty when clean). Raises ProviderError on
    failure, which the caller turns into a denial.
    """
    ids, _details = _query_osv(identity["ecosystem"], identity["name"], identity["version"])
    return [i for i in ids if i.startswith("MAL-")]


_WHEEL = re.compile(r"^(?P<name>.+?)-(?P<ver>[^-]+)(?:-\d[^-]*)?-(?P<py>[^-]+)-(?P<abi>[^-]+)-(?P<plat>[^-]+)\.whl$")


def _version_pair(text) -> tuple | None:
    match = re.match(r"\s*(\d+)\.(\d+)", text or "")
    return (int(match.group(1)), int(match.group(2))) if match else None


def _platform_tags() -> tuple:
    """(os family, arch, os version) of this machine, as wheel tags spell them.

    The version is macOS's (major, minor) or glibc's on Linux, the floor a
    `macosx_X_Y` or `manylinux_X_Y` tag sets; None when it cannot be read.
    """
    import os
    import platform
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "aarch64": "arm64" if sys.platform == "darwin" else "aarch64"}.get(machine, machine)
    family = "macosx" if sys.platform == "darwin" else "win" if sys.platform.startswith("win") else "linux"
    version = None
    if family == "macosx":
        version = _version_pair(platform.mac_ver()[0])
    elif family == "linux":
        try:
            libc = os.confstr("CS_GNU_LIBC_VERSION") or ""  # "glibc 2.35"; absent on musl
        except (AttributeError, ValueError, OSError):
            libc = ""
        if libc.startswith("glibc "):
            version = _version_pair(libc[6:])
    return family, arch, version


_PROJECT_MARKERS = ("pyproject.toml", ".python-version", ".venv")


def _project_dir(directory, stop=None) -> Path:
    """The Python project a command in `directory` acts on: the nearest
    directory at or above it holding a pyproject.toml, a .python-version or
    a .venv, as uv finds it, climbing no higher than `stop` (the guarded
    project). With no `stop`, or a `directory` outside it, only `directory`
    itself is read: a user-wide pin above the project is not the project's.
    `directory` itself when nothing is found."""
    start = Path(directory)
    limit = Path(stop) if stop is not None else start
    try:
        start.relative_to(limit)
    except ValueError:
        limit = start
    current = start
    while True:
        try:
            if any((current / marker).exists() for marker in _PROJECT_MARKERS):
                return current
        except OSError:
            return start
        if current == limit or current.parent == current:
            return start
        current = current.parent


def _venv_python(environment) -> tuple | None:
    """(major, minor) from an environment's pyvenv.cfg; None when it cannot be
    read or is not CPython."""
    try:
        cfg = (Path(environment) / "pyvenv.cfg").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    fields = {}
    for line in cfg.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip().lower()] = value.strip()
    if fields.get("implementation", "cpython").lower() != "cpython":
        return None
    return _version_pair(fields.get("version_info") or fields.get("version"))


# Where `evidence.target_python` came from. The first five are the project
# naming its Python; the last two are an interpreter the review assumed the
# installer runs, because the project names none.
PYTHON_SOURCES = ("command-environment", "project-venv", "recorded-environment", "python-version",
                  "requires-python", "uv-python-find", "path-python3")
ASSUMED_PYTHON_SOURCES = ("uv-python-find", "path-python3")


def project_interpreter(root, stop=None, environments=()) -> tuple:
    """((major, minor), source) of the CPython the project installs into, or
    (None, None).

    `root` is the directory the command runs in (the guarded project when no
    command names one); the project is found from there (`_project_dir`), so
    an app in a subdirectory is judged by its own interpreter. The hook runs
    under its own `uv run --no-project` interpreter, so its
    `sys.version_info` says nothing about the project.
    Read in order: the `pyvenv.cfg` of an environment the command names
    (`environments`: a literal UV_PROJECT_ENVIRONMENT, or VIRTUAL_ENV with
    `--active`), the project's `.venv/pyvenv.cfg`, the `pyvenv.cfg` of an
    environment outside the tree that an earlier command in this directory
    installed into (recorded under `stop`, the guarded project), uv's
    `.python-version` pin, then a `requires-python` that names exactly one
    minor (`==3.12.*`, `~=3.12.0`). A non-CPython environment falls through. A
    floor such as `>=3.11` names no single interpreter and reads as unknown.
    The source is one of the first five `PYTHON_SOURCES`.
    """
    if root is None:
        return None, None
    base = _project_dir(root, stop)
    recorded = []
    if stop is not None:
        try:
            recorded = store.recorded_environments(stop, root)
        except Exception:  # noqa: BLE001 - the record fails soft; the pin is still read
            recorded = []
    candidates = [(environment, "command-environment") for environment in environments]
    candidates.append((base / ".venv", "project-venv"))
    candidates += [(environment, "recorded-environment") for environment in recorded]
    for environment, source in candidates:
        found = _venv_python(environment)
        if found:
            return found, source
    try:
        pin = (base / ".python-version").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        pin = ""
    match = re.match(r"(?:cpython[-@])?(\d+)\.(\d+)(?:[.\-]|$)", pin.splitlines()[0] if pin else "")
    if match:
        return (int(match.group(1)), int(match.group(2))), "python-version"
    try:
        with (base / "pyproject.toml").open("rb") as handle:
            declared = (tomllib.load(handle).get("project") or {}).get("requires-python")
    except (OSError, tomllib.TOMLDecodeError, AttributeError):
        declared = None
    if isinstance(declared, str):
        match = re.fullmatch(r"\s*(?:==\s*(\d+)\.(\d+)(?:\.\*|\.\d+)?|~=\s*(\d+)\.(\d+)\.\d+)\s*", declared)
        if match:
            major, minor = match.group(1, 2) if match.group(1) else match.group(3, 4)
            return (int(major), int(minor)), "requires-python"
    return None, None


def project_python(root, stop=None, environments=()) -> tuple | None:
    """(major, minor) of the CPython the project installs into, or None
    (`project_interpreter` without its source)."""
    return project_interpreter(root, stop, environments)[0]


# When the project names no Python, the interpreter a bare `pip` or `uv`
# most likely runs is the `python3` on PATH. It is asked once per process,
# with `-I` so nothing in the environment or the working directory loads
# into it, and given a short deadline.
_PATH_PYTHON_NAME = "python3"
_PATH_PYTHON_TIMEOUT_SECONDS = 2.0
_PATH_PYTHON_CODE = ("import sys, sysconfig; print(sys.implementation.name, sys.version_info[0], "
                     "sys.version_info[1], 1 if sysconfig.get_config_var('Py_GIL_DISABLED') else 0)")
_PATH_PYTHON = {"probed": False, "value": None}
_PATH_PYTHON_LOCK = threading.Lock()


def _probe_interpreter(found) -> tuple | None:
    """(major, minor) of the interpreter at `found`, run with `-I`, or None:
    not an absolute path, not CPython, a free-threaded build, slow, or a
    failure of any kind."""
    import os
    import subprocess
    if not found or not os.path.isabs(found):
        return None
    try:
        done = subprocess.run([found, "-I", "-c", _PATH_PYTHON_CODE], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=_PATH_PYTHON_TIMEOUT_SECONDS, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    match = re.fullmatch(r"(\w+) (\d+) (\d+) ([01])", (done.stdout or "").strip())
    if done.returncode != 0 or not match or match.group(1) != "cpython" or match.group(4) != "0":
        return None
    return int(match.group(2)), int(match.group(3))


def _probe_path_python() -> tuple | None:
    """(major, minor) of the `python3` on PATH, or None: not found, or
    `_probe_interpreter` refused it."""
    import shutil
    return _probe_interpreter(shutil.which(_PATH_PYTHON_NAME))


def path_python() -> tuple | None:
    """(major, minor) of the CPython `python3` on PATH, probed once per
    process and then cached; None when the probe failed. Only read when the
    project's own Python is unknown and only CPython-specific wheels exist."""
    with _PATH_PYTHON_LOCK:
        if not _PATH_PYTHON["probed"]:
            _PATH_PYTHON["value"] = _probe_path_python()
            _PATH_PYTHON["probed"] = True
        return _PATH_PYTHON["value"]


# uv does not take the `python3` on PATH: by default it prefers an
# interpreter it manages, and reads a global pin and the project's
# configuration. For a uv command, uv itself is asked which interpreter it
# would use, from the project's directory, once per directory per process.
# An active environment is left out of the child's environment: `uv sync`,
# `uv add` and `uvx` ignore it, and the hook's own runner may have set it.
# Nothing is downloaded.
_UV_NAME = "uv"
_UV_FIND_TIMEOUT_SECONDS = 3.0
_UV_FIND_ARGS = ("python", "find", "--no-python-downloads")
_UV_FIND_UNSET = ("VIRTUAL_ENV", "CONDA_PREFIX")
_UV_PYTHON = {}
_UV_PYTHON_LOCK = threading.Lock()


def _probe_uv_python(directory) -> tuple | None:
    """(major, minor) of the interpreter `uv python find` names when run in
    `directory`, or None: uv not found, not an absolute path, a non-zero
    exit, slow, an answer that is not an absolute path to a file, or an
    interpreter `_probe_interpreter` refuses."""
    import os
    import shutil
    import subprocess
    uv = shutil.which(_UV_NAME)
    if not uv or not os.path.isabs(uv):
        return None
    env = {key: value for key, value in os.environ.items() if key not in _UV_FIND_UNSET}
    try:
        done = subprocess.run([uv, *_UV_FIND_ARGS], cwd=str(directory), env=env, capture_output=True,
                              text=True, stdin=subprocess.DEVNULL, timeout=_UV_FIND_TIMEOUT_SECONDS,
                              check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    lines = (done.stdout or "").strip().splitlines()
    found = lines[-1].strip() if lines else ""
    if done.returncode != 0 or not os.path.isabs(found) or not os.path.isfile(found):
        return None
    return _probe_interpreter(found)


def uv_python(directory) -> tuple | None:
    """(major, minor) of the CPython uv would use in `directory`, asked once
    per directory per process and then cached; None when the probe failed.
    Only read for a uv command when the project's own Python is unknown and
    only CPython-specific wheels exist."""
    import os
    if directory is None:
        return None
    key = os.path.realpath(directory)
    with _UV_PYTHON_LOCK:
        if key not in _UV_PYTHON:
            _UV_PYTHON[key] = _probe_uv_python(key)
        return _UV_PYTHON[key]


def assumed_wheel(evidence) -> str | None:
    """The install-time line for a release judged `wheel` against an
    interpreter the review assumed, or None. Only CPython-specific wheels
    sent the review to an assumed interpreter, so that wheel holds only if
    the installer runs it; the line says so instead of "no install-time
    code"."""
    if not isinstance(evidence, dict) or evidence.get("distribution") != "wheel":
        return None
    if evidence.get("target_python_source") not in ASSUMED_PYTHON_SOURCES:
        return None
    python = _version_pair(evidence.get("target_python"))
    if python is None:
        return None
    return f"wheel for CPython {python[0]}.{python[1]} (assumed interpreter)"


def _default_root():
    """The guarded project, for callers that do not name one (the approve-time
    refresh): CLAUDE_PROJECT_DIR, else this file's install site."""
    try:
        return store.project_root(__file__)
    except (store.StoreError, IndexError):
        return None


_CP = re.compile(r"cp3(\d+)")


def _python_tag_ok(py: str, abi: str, python) -> bool:
    """One (python tag, ABI tag) pair against the project's CPython, as pip's
    own tag list ranks them. Unknown Python accepts only `py3-none` and
    `abi3`: a `cp3x` wheel fits one interpreter, and nothing says the
    installer runs that one. PyPy and free-threaded tags never match a
    CPython project."""
    cp = _CP.fullmatch(py)
    if abi == "none":
        if py == "py3":
            return True
        minor = re.fullmatch(r"py3(\d+)", py)
        if minor:
            return python is not None and (3, int(minor.group(1))) <= python
        return bool(cp) and python == (3, int(cp.group(1)))
    if abi == "abi3":
        return bool(cp) and (python is None or (3, int(cp.group(1))) <= python)
    own = re.fullmatch(r"cp3(\d+)[mdu]?", abi)
    return bool(cp and own) and own.group(1) == cp.group(1) and python == (3, int(cp.group(1)))


_LEGACY_MANYLINUX = {"manylinux1": (2, 5), "manylinux2010": (2, 12), "manylinux2014": (2, 17)}


def _platform_tag_ok(plat: str, family: str, arch: str, os_version) -> bool:
    if plat == "any":
        return True
    if family == "macosx":
        match = re.fullmatch(r"macosx_(\d+)_(\d+)_(\w+)", plat)
        return bool(match) and os_version is not None \
            and (int(match.group(1)), int(match.group(2))) <= os_version \
            and (match.group(3) in (arch, "universal2") or (arch == "x86_64" and match.group(3) == "intel"))
    if family == "linux":
        if plat == "linux_" + arch:
            return True
        match = re.fullmatch(r"manylinux_(\d+)_(\d+)_(\w+)", plat)
        floor = (int(match.group(1)), int(match.group(2))) if match else None
        tag_arch = match.group(3) if match else None
        for legacy, legacy_floor in _LEGACY_MANYLINUX.items():
            if plat.startswith(legacy + "_"):
                floor, tag_arch = legacy_floor, plat[len(legacy) + 1:]
        return floor is not None and tag_arch == arch and os_version is not None and floor <= os_version
    if family == "win":
        return plat == {"x86_64": "win_amd64", "arm64": "win_arm64"}.get(arch, "win32")
    return False


def wheel_compatible(filename, tags=None, python=None) -> bool:
    """Whether pip could install this wheel into the
    project rather than build the sdist.

    `tags` is (os family, arch, os version) and defaults to this machine;
    `python` is the project's (major, minor) from `project_python` (or an
    assumed interpreter, `uv_python` or `path_python`), never the hook's own, and None when it
    is unknown, which accepts only `py3-none` and `abi3` wheels. A
    wheel counts only when one of its (python, ABI) pairs fits that Python and
    one platform tag fits this machine, including the macOS or glibc minimum
    the tag sets. Anything else unknown -- the host's OS version, a musllinux
    or PyPy tag, an unparseable name -- reads as incompatible, which only ever
    makes the release `sdist-build`.
    """
    match = _WHEEL.match(filename or "")
    if not match:
        return False
    family, arch, *rest = tags or _platform_tags()
    os_version = rest[0] if rest else None
    if not any(_python_tag_ok(py, abi, python)
               for py in match.group("py").split(".") for abi in match.group("abi").split(".")):
        return False
    return any(_platform_tag_ok(plat, family, arch, os_version) for plat in match.group("plat").split("."))


def _metadata_signals(evidence: dict, provenance, now: datetime | None = None) -> list:
    """Deterministic risk signals from dates, counts and names.

    Ecosystem-neutral: both providers fill the same evidence keys. A missing
    value yields no signal -- silence is not an all-clear, and the prompt
    renders the field as unknown rather than as clean.
    """
    now = now or _utcnow()
    signals = []
    package_age = _age_days(evidence.get("package_created_at"), now)
    version_age = _age_days(evidence.get("version_published_at"), now)
    last_age = _age_days(evidence.get("last_published_at"), now)
    evidence["package_age_days"] = package_age
    evidence["version_age_days"] = version_age
    if package_age is not None and package_age < FRESH_PACKAGE_DAYS:
        signals.append(f"package first published {package_age} day(s) ago")
    releases = evidence.get("release_count")
    if releases is not None and releases < MIN_RELEASES:
        signals.append(f"only {releases} release(s) on the registry")
    if version_age is not None and version_age < FRESH_VERSION_DAYS:
        note = f"version published {version_age} day(s) ago"
        if isinstance(provenance, dict) and not provenance.get("attested"):
            note += ", no provenance attestation"
        signals.append(note)
    if last_age is not None and last_age > STALE_PUBLISH_DAYS:
        signals.append(f"last publish {last_age // 365} year(s) ago")
    if evidence.get("deprecated"):
        signals.append(f"deprecated on the registry: {evidence['deprecated']}")
    publisher = evidence.get("publisher")
    maintainers = evidence.get("maintainers") or []
    # A trusted-publisher release names the CI identity ("GitHub Actions") as
    # publisher, usually with an attestation; that is the expected shape, not
    # a takeover, and the same test as the tier's publisher criterion.
    if publisher and maintainers and not _known_publisher(evidence, provenance):
        signals.append(f"version published by '{publisher}', who is not a listed maintainer")
    if evidence.get("license") is None:
        signals.append("no license declared")
    return signals


def store_registry(request) -> str:
    return request.registry


def _osv_vulns(result) -> list:
    """The `vulns` of one OSV answer, or ProviderError when it is not one.

    `{}` is OSV's clean answer, so anything that is not
    exactly that shape -- an error object on a 200, a dict where the list
    belongs, an id that is not a string, a paginated answer we do not follow --
    must fail the mandatory check rather than read as "no advisories".
    """
    if not isinstance(result, dict) or set(result) - {"vulns"}:
        raise ProviderError("OSV returned a malformed or error response")
    vulns = result.get("vulns", [])
    if not isinstance(vulns, list) or not all(
            isinstance(v, dict) and isinstance(v.get("id"), str) and v["id"] for v in vulns):
        raise ProviderError("OSV returned malformed vulnerability records")
    return vulns


def _osv_records(ecosystem: str, name: str, version: str) -> list:
    """The full OSV records for one exact version: one query, validated."""
    payload = {
        "package": {"name": name, "ecosystem": _OSV_ECOSYSTEM[ecosystem]},
        "version": version,
    }
    result = _mandatory_json(OSV_QUERY_URL, data=payload)
    if result is None:
        raise ProviderError("OSV query returned no response")
    return _osv_vulns(result)


def _osv_ids(vulns) -> tuple:
    ids = [v["id"] for v in vulns]
    details = [{"id": v["id"], "summary": v.get("summary")} for v in vulns]
    return ids, details


def _query_osv(ecosystem: str, name: str, version: str):
    return _osv_ids(_osv_records(ecosystem, name, version))


# ---------------------------------------------------------------------------
# The advisories of the reviewed version and the release that fixes them,
# parsed from the OSV records the review already holds.
# ---------------------------------------------------------------------------

# Advisory text is written by whoever files the advisory: untrusted, like
# researched content. Stored one line, without control or format characters,
# and cut at this length.
ADVISORY_SUMMARY_CHARS = 200
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")
_SERIOUS = ("HIGH", "CRITICAL")
_ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
_NPM_BOUND = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
_PYPI_BOUND = re.compile(r"(\d+(?:\.\d+)*)(.*)")
_PYPI_POST = re.compile(r"[.-]?(?:post|rev|r)(\d*)")


def plain_text(value, limit: int) -> str | None:
    """Untrusted text as one line: control and format characters (Unicode Cc
    and Cf: bidi overrides, zero-width marks) dropped, whitespace collapsed,
    cut at `limit` with an ellipsis. None when nothing is left."""
    if not isinstance(value, str):
        return None
    text = "".join(" " if ch in "\t\n\r\x0b\x0c" else ch for ch in value
                   if ch in "\t\n\r\x0b\x0c" or unicodedata.category(ch) not in ("Cc", "Cf"))
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[:max(1, limit - 1)].rstrip() + "…"
    return text or None


def _bound_key(ecosystem: str, version):
    """An order key for a version or an OSV range bound, or None.

    `_stable_key` reads final releases only, and OSV bounds are often
    prereleases (`3.2a1`, `15.0.0-canary.1`). Here a prerelease ranks below its
    final release, and prereleases of one release are ordered among themselves
    (`_pre_key`), so a range from `2.0.0-rc.1` to `2.0.0-rc.3` ends before
    2.0.0. `0` is OSV's "every version"."""
    if not isinstance(version, str):
        return None
    if version == "0":
        return ((0,), 0, ())
    if ecosystem == "npm":
        match = _NPM_BOUND.fullmatch(version)
        if not match:
            return None
        pre = match.group(4)
        return (tuple(int(p) for p in match.group(1, 2, 3)), 0 if pre else 1,
                _pre_key("npm", pre[1:]) if pre else ())
    if "!" in version or "+" in version:
        return None  # an epoch or a local version: not read, so never misplaced
    match = _PYPI_BOUND.fullmatch(version.lower())
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    rest = match.group(2)
    if not rest:
        return (tuple(parts), 1, ())
    post = _PYPI_POST.fullmatch(rest)
    if post:
        return (tuple(parts), 2, (int(post.group(1) or 0),))
    pre = _pre_key("pypi", rest) if not re.search(r"post|rev|-\d", rest) else ()
    # a, b, rc, dev: before the final release. Anything else (a dev of a post
    # release, an implicit post `1.0-1`) is not read.
    return (tuple(parts), 0, pre) if pre else None


_PYPI_PRE = re.compile(r"(alpha|a|beta|b|preview|pre|rc|c)[._-]?(\d*)")
_PYPI_DEV = re.compile(r"dev[._-]?(\d*)")
_PYPI_PRE_RANK = {"alpha": 1, "a": 1, "beta": 2, "b": 2, "preview": 3, "pre": 3, "rc": 3, "c": 3}


def _pre_key(ecosystem: str, text: str) -> tuple:
    """An order key for the prerelease part of a version: npm's dot-separated
    identifiers by semver's rules (numbers below words), PyPI's dev < a < b <
    rc with their numbers, a `.devN` below the release it precedes. Text it cannot read keys as () and ties."""
    if ecosystem == "npm":
        return tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in text.split("."))
    text = text.lower()
    dev = _PYPI_DEV.search(text)
    rest = _PYPI_DEV.sub("", text).strip("._-")
    pre = _PYPI_PRE.fullmatch(rest)
    if (rest and not pre) or (not pre and not dev):
        return ()  # `1.0.final`, `2.0.0-patch3`: not read
    # (phase, number, then 0 for a .devN of it, which comes first, else 1): 2.0.dev1 <
    # 2.0a1 < 2.0rc1.dev2 < 2.0rc1.
    phase = (_PYPI_PRE_RANK[pre.group(1)], int(pre.group(2) or 0)) if pre else (0, 0)
    return (*phase, 0 if dev else 1, int(dev.group(1) or 0) if dev else 0)


def _final_text(ecosystem: str, value):
    """A range bound as the final release it names (`v2.0.0` and `2.0.0+build`
    are 2.0.0 on npm), or None for a prerelease or a bound not read."""
    if _stable_key(ecosystem, value) is not None:
        return value
    match = _NPM_BOUND.fullmatch(value) if ecosystem == "npm" and isinstance(value, str) else None
    plain = ".".join(match.group(1, 2, 3)) if match and not match.group(4) else None
    return plain if plain and _stable_key(ecosystem, plain) is not None else None


def _range_end(ecosystem: str, events, key):
    """For one OSV range and a version key: None when the version is outside
    it, `(False, None, None)` when the range cannot be read, otherwise
    `(True, fixed, after)` where `fixed` is the `fixed` event that ends the
    stretch holding the version, or None (`last_affected`, no end, a prerelease
    fix), and `after` the `last_affected` release that ends it, or None."""
    points = []
    for event in events if isinstance(events, list) else ():
        if not isinstance(event, dict):
            continue
        for kind in ("introduced", "fixed", "last_affected"):
            if kind in event:
                bound = _bound_key(ecosystem, event[kind])
                if bound is None:
                    return False, None, None
                points.append((bound, kind, event[kind]))
    starts = [bound for bound, kind, _v in points if kind == "introduced" and bound <= key]
    if not starts:
        return None
    start = max(starts)
    for bound, kind, _v in points:
        if (kind == "fixed" and start < bound <= key) or (kind == "last_affected" and start <= bound < key):
            return None  # the stretch that holds the version ended before it
    ends = sorted((bound, kind, value) for bound, kind, value in points
                  if (kind == "fixed" and bound > key) or (kind == "last_affected" and bound >= key))
    if not ends:
        return True, None, None
    _bound, kind, value = ends[0]
    final = _final_text(ecosystem, value)
    if kind == "last_affected":
        return True, None, final
    if final is None:
        # A prerelease fix: no final release to name, but the fix is after it.
        return True, None, value if _bound_key(ecosystem, value) is not None else None
    return True, final, None


def _record_fix(record: dict, ecosystem: str, name: str, version: str):
    """(holds the version, fix) of one OSV record for this package only.

    Only `affected[]` entries naming this package in this ecosystem count (a
    record may list scrapy beside brotli, lodash-es beside lodash), and only
    SEMVER and ECOSYSTEM ranges. Several ranges holding the version need every
    one of their fixes, so the highest; one with no fix means none."""
    key = _bound_key(ecosystem, version)
    if key is None:
        return False, None, None
    wanted = _pypi_normalise(name) if ecosystem == "pypi" else name
    holds, fixes, unfixed, afters = False, [], False, []
    for affected in record.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != _OSV_ECOSYSTEM[ecosystem]:
            continue
        found = package.get("name")
        found = _pypi_normalise(found) if ecosystem == "pypi" and isinstance(found, str) else found
        if found != wanted:
            continue
        for span in affected.get("ranges") or []:
            if not isinstance(span, dict) or span.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            end = _range_end(ecosystem, span.get("events"), key)
            if end is None or end[0] is False:
                continue
            holds = True
            if end[1] is None:
                unfixed = True
                if end[2] is not None:
                    afters.append(end[2])
                else:
                    afters.append(None)
            else:
                fixes.append(end[1])
    if not holds or unfixed or not fixes:
        # Every stretch holding it ends in `last_affected` (or a prerelease fix): the
        # fix is after the highest. One that ends in a final fix leaves none.
        after = (max(afters, key=lambda v: _bound_key(ecosystem, v))
                 if holds and afters and None not in afters and not fixes else None)
        return holds, None, after
    return True, max(fixes, key=lambda v: _stable_key(ecosystem, v)), None


def _severity_of(record: dict):
    specific = record.get("database_specific")
    word = specific.get("severity") if isinstance(specific, dict) else None
    word = word.upper() if isinstance(word, str) else None
    word = "MODERATE" if word == "MEDIUM" else word
    return word if word in SEVERITIES else None


def _reviewed_flag(record: dict) -> bool:
    specific = record.get("database_specific")
    return isinstance(specific, dict) and specific.get("github_reviewed") is True


def osv_advisories(ecosystem: str, name: str, version: str, vulns) -> list:
    """One entry per non-malware OSV record of the reviewed version.

    `{id, summary, aliases, same_as, severity, reviewed, fixed, serious}`.
    Records for one vulnerability under several ids (a GHSA and a PYSEC that
    alias each other or share a CVE) form a group: a record without a severity
    takes the highest of its group, a group with a GitHub-reviewed record is
    reviewed, and a reviewed record that holds the version decides the group's
    fix, so two ids never disagree silently. `fixed_after` is the
    `last_affected` release when the range ends there (every later release is
    clear of it). Serious: HIGH, CRITICAL, or an unknown severity with a fix
    or a `fixed_after`."""
    records = [v for v in vulns or () if isinstance(v, dict) and isinstance(v.get("id"), str)
               and not v["id"].startswith("MAL-")]
    names = []
    for record in records:
        aliases = record.get("aliases") if isinstance(record.get("aliases"), list) else []
        names.append({record["id"]} | {a for a in aliases if isinstance(a, str)})
    parent = list(range(len(records)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(records)):
        for j in range(i):
            if names[i] & names[j]:
                parent[root(i)] = root(j)
    own = [_record_fix(record, ecosystem, name, version) for record in records]
    groups = {}
    for i in range(len(records)):
        groups.setdefault(root(i), []).append(i)
    rank = {word: n for n, word in enumerate(SEVERITIES)}
    out = []
    for i, record in enumerate(records):
        members = groups[root(i)]
        severity = _severity_of(record) or max(
            (_severity_of(records[m]) for m in members if _severity_of(records[m])),
            key=lambda word: rank[word], default=None)
        reviewed = any(_reviewed_flag(records[m]) for m in members)
        deciding = [m for m in members if _reviewed_flag(records[m]) and own[m][0]]
        if deciding and not (_reviewed_flag(record) and own[i][0]):
            fixes = [own[m][1] for m in deciding]
            fixed = None if None in fixes else max(fixes, key=lambda v: _stable_key(ecosystem, v))
            afters = [own[m][2] for m in deciding]
            after = (max(afters, key=lambda v: _bound_key(ecosystem, v))
                     if fixed is None and afters and None not in afters else None)
            source = deciding
        else:
            fixed, after, source = own[i][1], own[i][2], [i]
        severity = severity or "unknown"
        aliases = [a for a in record.get("aliases") or [] if isinstance(a, str) and _ADVISORY_ID.fullmatch(a)]
        out.append({
            "id": record["id"],
            "summary": plain_text(record.get("summary") or record.get("details"), ADVISORY_SUMMARY_CHARS),
            "aliases": aliases[:20],
            "same_as": [records[m]["id"] for m in members if m != i],
            "severity": severity,
            "reviewed": reviewed,
            "fixed": fixed,
            "fixed_after": after,
            "serious": severity in _SERIOUS or (severity == "unknown" and (fixed or after) is not None),
            "_source": [records[m] for m in source],
        })
    return out


# The release a vulnerable version should move to.
# It is looked for inside the range the project itself declares for the
# package, checked against OSV before it is named, and a release outside that
# range is only ever one of two choices the developer makes.

# Extra OSV calls one review may spend checking the releases it names. Each is
# optional, like the reputation calls: a failure, the cap or the deadline names the release
# as not checked and never denies. A call starts only when it ends before the
# hook's deadline (`set_retry_deadline`), so the budget arithmetic is unchanged.
FIX_CHECK_CALLS = 3
# A line whose newest release is older than this, while a newer line released
# since, looks unmaintained.
UNMAINTAINED_LINE_DAYS = 365
# The line also looks unmaintained when the release that clears the advisories
# outside the range came out more than this long after the line's newest
# release: the newer line shipped the fix and the old line did not follow.
FIX_LAG_DAYS = 90
MAJOR_LINE = "major line"
# A date-versioned package (`CALVER_MAJOR`) with no declared range: its first
# number is a year, so its "major line" would end with the year. Every later
# release is looked at instead.
LATER_RELEASES = "later releases"


def _major(ecosystem: str, version):
    key = _stable_key(ecosystem, version) if isinstance(version, str) else None
    if key is None:
        return None
    return key[0] if ecosystem == "npm" else key[0][0]


# A first component this large is a year (certifi 2024.8.30), not a major: a
# date-versioned package changes it every year, and that is no major upgrade.
CALVER_MAJOR = 1000


def major_upgrade(ecosystem: str, old, new) -> bool:
    """Whether `new` moves to a higher major than `old` (a version, or the line
    number). A prerelease counts by its own major; a downgrade, the same major
    and date versions are not major upgrades."""
    def major(version):
        if isinstance(version, int):
            return version
        key = _bound_key(ecosystem, version) if isinstance(version, str) and version != "0" else None
        return key[0][0] if key else None
    before, after = major(old), major(new)
    return before is not None and after is not None and before < after < CALVER_MAJOR


def _declared_npm(name: str, directory):
    import manifest
    for found, spec in manifest._npm_dep_specs(directory):
        if found == name and isinstance(spec, str):
            return spec.strip(), "package.json"
    return None


def _pyproject_requirements(data) -> list:
    """Every requirement string a pyproject.toml declares: [project] dependencies and
    optional-dependencies, [dependency-groups] and uv's dev-dependencies."""
    out = []
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    out += project.get("dependencies") or [] if isinstance(project.get("dependencies"), list) else []
    optional = project.get("optional-dependencies")
    for group in (optional.values() if isinstance(optional, dict) else ()):
        out += group if isinstance(group, list) else []
    groups = data.get("dependency-groups")
    for group in (groups.values() if isinstance(groups, dict) else ()):
        out += group if isinstance(group, list) else []
    uv = (data.get("tool") or {}).get("uv") if isinstance(data.get("tool"), dict) else None
    dev = uv.get("dev-dependencies") if isinstance(uv, dict) else None
    out += dev if isinstance(dev, list) else []
    return [r for r in out if isinstance(r, str)]


def _declared_pypi(name: str, directory):
    path = Path(directory) / "pyproject.toml"
    if not path.is_file():
        return None
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    # Every requirement naming the package: a bare name says nothing about the
    # range, and two different ranges leave none (the major line stands in).
    ranges = set()
    for requirement in _pyproject_requirements(data if isinstance(data, dict) else {}):
        parsed = requirement_specifiers(requirement)
        found = _BUILD_REQUIREMENT.match(requirement.split(";", 1)[0])
        if not found or _pypi_normalise(found.group("name")) != _pypi_normalise(name):
            continue
        if parsed is None:
            return "unreadable", "pyproject.toml"
        specifiers, _named = parsed
        if specifiers:
            ranges.add(",".join(op + bound for op, bound in specifiers))
    if len(ranges) != 1:
        return None
    return ranges.pop(), "pyproject.toml"


def _exact_spec(ecosystem: str, spec: str) -> bool:
    if ecosystem == "npm":
        return bool(_SEMVER.fullmatch(spec.lstrip("=v").strip()))
    parsed = requirement_specifiers(f"x{spec}")
    return parsed is not None and len(parsed[0]) == 1 and parsed[0][0][0] == "==" \
        and not parsed[0][0][1].endswith(".*")


def range_admits(ecosystem: str, fix_range: dict, version: str) -> bool:
    """Whether the range of `fix_range` admits the final release `version`."""
    if _stable_key(ecosystem, version) is None:
        return False
    if fix_range.get("source") == MAJOR_LINE:
        return _major(ecosystem, version) == fix_range.get("line")
    if fix_range.get("source") == LATER_RELEASES:
        base = _stable_key(ecosystem, str(fix_range.get("spec", ""))[2:])
        return base is not None and _stable_key(ecosystem, version) >= base
    spec = fix_range.get("spec")
    if ecosystem == "npm":
        return npm_range_admits(spec, version) is True
    parsed = requirement_specifiers(f"x{spec}")
    return parsed is not None and all(_specifier_allows(version, op, bound) for op, bound in parsed[0])


# A declared range the prompt and denial can print (`hook._fix_range` reads the
# same pattern): digits and range operators only, with at least one digit. A
# manifest is the project's own text and may be anyone's, so a spec with
# letters in it (a prerelease tag, or prose after `||`) is not used, and the
# major line stands in.
RANGE_TEXT = re.compile(r"(?=[^0-9]*[0-9])[0-9xX.*^~<>=!|, -]{1,64}")


def _manifest_dir(directory, root, filename: str):
    """The nearest directory at or above `directory`, no higher than `root`,
    that holds `filename`: the manifest npm or uv acts on for a command run in
    a subdirectory. `directory` itself when `root` is not above it."""
    here = Path(directory)
    chain = [here]
    if root is not None:
        try:
            top, start = Path(root).resolve(), here.resolve()
        except OSError:
            top = start = None
        if top is not None and (start == top or top in start.parents):
            chain = [start, *[p for p in start.parents if p == top or top in p.parents]]
    return next((d for d in chain if (d / filename).is_file()), here)


def fix_range(ecosystem: str, name: str, version: str, directory=None, root=None):
    """{spec, source, line}: the range a fix is looked for in, or None when the
    reviewed version is not a final release.

    The range the project declares for this package in its own package.json or
    pyproject.toml (`source` names the file), the nearest one at or above
    `directory` inside `root`; other packages' requirements
    (peer dependencies) are never read. With no declaration, an exact pin, a
    range this reader cannot judge or one that does not admit the reviewed
    version, the major line of the reviewed version (`0.x` for 0.21.0: the
    major number, not caret's rule for 0.x)."""
    major = _major(ecosystem, version)
    if major is None:
        return None
    line = ({"spec": f">={version}", "source": LATER_RELEASES, "line": major}
            if major >= CALVER_MAJOR and RANGE_TEXT.fullmatch(f">={version}")
            else {"spec": f"{major}.x", "source": MAJOR_LINE, "line": major})
    if directory is None:
        return line
    try:
        declared = (_declared_npm(name, _manifest_dir(directory, root, "package.json"))
                    if ecosystem == "npm"
                    else _declared_pypi(name, _manifest_dir(directory, root, "pyproject.toml")))
    except Exception:  # an unreadable manifest is no declaration
        return line
    if not declared or declared[0] == "unreadable" or _exact_spec(ecosystem, declared[0]) \
            or not RANGE_TEXT.fullmatch(declared[0]):
        return line
    found = {"spec": declared[0], "source": declared[1], "line": major}
    return found if range_admits(ecosystem, found, version) else line


def _record_holds(record: dict, ecosystem: str, name: str, version: str, read: bool = False) -> bool:
    """Whether one OSV record affects `version` of this package. A range that
    cannot be read counts as holding it: a release is cleared only when every
    range says so. With `read`, only a range that was read and holds it counts
    (`_known`: whether this parser can place the record at all)."""
    key = _bound_key(ecosystem, version)
    if key is None:
        return not read
    wanted = _pypi_normalise(name) if ecosystem == "pypi" else name
    for affected in record.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != _OSV_ECOSYSTEM[ecosystem]:
            continue
        found = package.get("name")
        found = _pypi_normalise(found) if ecosystem == "pypi" and isinstance(found, str) else found
        if found != wanted:
            continue
        for span in affected.get("ranges") or []:
            if not isinstance(span, dict) or span.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            end = _range_end(ecosystem, span.get("events"), key)
            if end is not None and (end[0] is True or not read):
                return True
    return False


def _serious_groups(advisories: list) -> list:
    """The serious advisories, one group per vulnerability (`same_as`):
    [{ids, records, reviewed}]."""
    groups = []
    for advisory in advisories:
        if not advisory.get("serious"):
            continue
        ids = {advisory["id"], *advisory.get("same_as", ())}
        group = next((g for g in groups if g["ids"] & ids), None)
        if group is None:
            group = {"ids": set(), "records": [], "reviewed": False}
            groups.append(group)
        group["ids"] |= ids
        group["records"] += list(advisory.get("_source") or ())
        group["reviewed"] = group["reviewed"] or bool(advisory.get("reviewed"))
    return groups


def _known(groups: list, ecosystem: str, name: str, version: str) -> list:
    """Mark each group `known` when one of its records holds `version` by a range
    this parser reads; a group it cannot place is never counted as cleared."""
    for group in groups:
        group["known"] = any(_record_holds(r, ecosystem, name, version, read=True) for r in group["records"])
    return groups


def _clears(group: dict, ecosystem: str, name: str, version: str) -> bool:
    return group.get("known", True) and bool(group["records"]) and not any(
        _record_holds(record, ecosystem, name, version) for record in group["records"])


class _Checker:
    """The optional OSV calls of one review: at most FIX_CHECK_CALLS, each only
    when it ends before the hook's deadline. `query` replaces the call in tests.
    A version asked once is answered from memory, and every record OSV returned
    is kept in `learned`, so the stay reuses what the walk found."""

    def __init__(self, ecosystem: str, name: str, calls: int = None, query=None):
        self.ecosystem, self.name = ecosystem, name
        self.left = FIX_CHECK_CALLS if calls is None else calls
        self.query = query
        self.seen, self.learned = {}, []

    def __call__(self, version: str):
        """("osv", records) or (why not checked, None)."""
        if version in self.seen:
            return self.seen[version]
        how, records = self._ask(version)
        if records is not None:
            self.seen[version] = (how, records)
            self.learned += [r for r in records if isinstance(r, dict)]
        return how, records

    def _ask(self, version: str):
        if self.left <= 0:
            return "call cap", None
        deadline = _retry_deadline
        if deadline is not None and time.monotonic() + TIMEOUT_SECONDS > deadline:
            return "deadline", None
        self.left -= 1
        try:
            if self.query is not None:
                return "osv", _osv_vulns(self.query(self.ecosystem, self.name, version))
            payload = {"package": {"name": self.name, "ecosystem": _OSV_ECOSYSTEM[self.ecosystem]},
                       "version": version}
            result = _request_json(OSV_QUERY_URL, data=payload)
            if result is None:
                return "provider failed", None
            return "osv", _osv_vulns(result)
        except Exception:  # optional: never a denial
            return "provider failed", None


def _malware_ids(records) -> list:
    return [r["id"] for r in records or () if isinstance(r, dict) and str(r.get("id", "")).startswith("MAL-")]


def _malware_covers(record: dict, ecosystem: str, name: str, version: str) -> bool:
    """Whether a malware record names `version` of this package: by a range, or
    in the versions it lists one by one, as malware records usually do."""
    if _record_holds(record, ecosystem, name, version):
        return True
    wanted = _pypi_normalise(name) if ecosystem == "pypi" else name
    for affected in record.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != _OSV_ECOSYSTEM[ecosystem]:
            continue
        found = package.get("name")
        found = _pypi_normalise(found) if ecosystem == "pypi" and isinstance(found, str) else found
        if found == wanted and version in (affected.get("versions") or []):
            return True
    return False


def _assess(ecosystem, name, version, groups, check) -> dict:
    """How one candidate release stands against the reviewed version's serious
    advisories (`groups`), in one place for the fix, the stay and the move.

    `{how, malware, held, own, theirs}`. OSV is asked about the candidate
    itself (`check`, optional). Its answer decides: `held` are the groups of
    the reviewed version the candidate still has, by their ranges or because
    OSV lists one of their ids for it (two ids of one vulnerability may
    disagree on the range, and an id is never cleared against OSV's own
    answer); `own` are the serious vulnerabilities it has that
    the reviewed version does not; `theirs` is both. Not asked (`how` says
    why), the ranges and the records OSV already returned for other releases
    stand in, a malware record among them included, and the candidate is
    named as not checked."""
    how, records = check(version)
    malware = _malware_ids(records)
    if records is None:
        learned = [r for r in getattr(check, "learned", ()) if isinstance(r, dict)]
        malware = sorted({r["id"] for r in learned if str(r.get("id", "")).startswith("MAL-")
                          and _malware_covers(r, ecosystem, name, version)})
        records = [r for r in learned if _record_holds(r, ecosystem, name, version)]
    records = [r for r in records if isinstance(r, dict) and not str(r.get("id", "")).startswith("MAL-")]
    theirs = _known(_serious_groups(osv_advisories(ecosystem, name, version, records)), ecosystem, name, version)
    # Any record OSV lists for the release, whatever severity it reads as there.
    listed = {r.get("id") for r in records}
    held = [g for g in groups if not _clears(g, ecosystem, name, version) or g["ids"] & listed]
    ids = {i for g in groups for i in g["ids"]}
    return {"how": how, "malware": malware, "held": held, "theirs": theirs,
            "own": [t for t in theirs if not (t["ids"] & ids)]}


def _first_clean(ecosystem, name, candidates, groups, check, passed):
    """The lowest of `candidates` (ascending) with nothing open: no serious
    advisory of the reviewed version and none of its own. (version,
    assessment) or None. A candidate OSV could not be asked about is named
    too, as not checked, but only when nothing already known holds it. One
    with advisories is passed over, and the walk skips, without a call, the
    later releases those advisories hold too; a malware record passes it over
    as well."""
    must = list(groups)
    for version in candidates:
        if not all(_clears(group, ecosystem, name, version) for group in must):
            continue
        found = _assess(ecosystem, name, version, groups, check)
        if found["malware"]:
            passed.append({"version": version, "advisories": found["malware"]})
            continue
        # Nothing open: by OSV's answer, or, when it could not be asked, by the
        # ranges and the records it already returned (then named as not checked).
        if not (found["held"] or found["own"]):
            return version, found
        passed.append({"version": version,
                       "advisories": sorted(i for g in found["held"] + found["own"] for i in g["ids"])})
        # Later releases these hold are skipped without a call. A group no range
        # places is left out: it would skip every later release unseen.
        must += [group for group in found["theirs"] if group.get("known")]
    return None


def _best_stay(ecosystem, name, inside, groups, check, passed):
    """The release inside the range to stay on when none is clean: the one the
    ranges say clears the most serious advisories, the newest on a tie (it
    carries the line's other fixes). (version, assessment) or None. Never a
    release OSV lists as malware, and never one that clears nothing, by the
    ranges or by OSV's answer for it."""
    malware = {p["version"] for p in passed if _malware_ids([{"id": i} for i in p.get("advisories") or ()])}

    def cleared(version):
        return sum(1 for g in groups if _clears(g, ecosystem, name, version))

    ranked = sorted(inside, key=lambda v: (cleared(v), _stable_key(ecosystem, v)), reverse=True)
    for version in ranked:
        if not cleared(version):
            return None
        if version in malware:
            continue
        found = _assess(ecosystem, name, version, groups, check)
        # OSV's own answer may hold every advisory the ranges said it clears.
        if not found["malware"] and len(found["held"]) < len(groups):
            return version, found
    return None


def _candidate(ecosystem, version, groups, found, fix_range_, releases, now, passed=()):
    """One named release as the report stores it. `clears` and `leaves` are the
    reviewed version's serious advisories it clears and still has;
    `own_advisories` the serious ones only it has, one id list per
    vulnerability. `checked` says OSV was asked about it; `check` why not."""
    cleared = [g for g in groups if g not in found["held"]]
    published = releases.get(version)
    age = _age_days(published, now) if published else None
    major = _major(ecosystem, version)
    return {
        "version": version,
        "published_at": published,
        "age_days": age,
        "settled": None if age is None else age >= FRESH_VERSION_DAYS,
        "clears": sorted(i for g in cleared for i in g["ids"]),
        "reviewed": all(g["reviewed"] for g in cleared),
        "leaves": sorted(i for g in found["held"] for i in g["ids"]),
        "own_advisories": [sorted(g["ids"]) for g in found["own"]],
        "checked": found["how"] == "osv",
        "check": found["how"],
        "passed_over": list(passed),
        "inside_range": range_admits(ecosystem, fix_range_, version),
        "major_upgrade": major is not None and major_upgrade(ecosystem, fix_range_.get("line"), version),
    }


def _line_notice(ecosystem, fix_range_, every, now, move=None):
    """What the range's own line shows: its newest release, that release's age
    and deprecation, whether a newer line released since, and how long after
    that newest release the fix outside the range (`move`) came out."""
    if not every:
        return None
    inside = [v for v in every if range_admits(ecosystem, fix_range_, v)]
    if not inside:
        return None
    newest = max(inside, key=lambda v: _stable_key(ecosystem, v))
    at = every[newest].get("at")
    age = _age_days(at, now) if at else None
    stamp = _parse_iso(at) if at else None
    newer = any(
        _stable_key(ecosystem, v) is not None and _stable_key(ecosystem, v) > _stable_key(ecosystem, newest)
        and not range_admits(ecosystem, fix_range_, v) and stamp is not None
        and (_parse_iso(info.get("at")) or stamp) > stamp
        for v, info in every.items())
    deprecated = bool(every[newest].get("deprecated"))
    stale = age is not None and age > UNMAINTAINED_LINE_DAYS and newer
    lag = None
    fixed_at = _parse_iso(move.get("published_at")) if isinstance(move, dict) and move.get("published_at") else None
    if fixed_at is not None and stamp is not None:
        lag = (fixed_at - stamp).days
    behind = lag is not None and lag > FIX_LAG_DAYS
    return {
        "kind": "unmaintained" if stale or deprecated or behind else "no fix in range",
        "line": fix_range_.get("line"),
        "newest": newest,
        "newest_at": at,
        "newest_age_days": age,
        "newest_deprecated": deprecated,
        "newer_line_since": newer,
        "fix_lag_days": lag,
    }


def fix_evidence(ecosystem: str, name: str, version: str, advisories: list, releases, every=None,
                 fix_range_=None, now=None, check=None, records=()) -> dict:
    """{fixed_release, fix_choice, fix_range} for the reviewed `version`.

    `fixed_release` is the LOWEST release inside `fix_range_` above the reviewed
    version with nothing open (`_first_clean`), among `releases` (version ->
    publish time, deprecated and fully yanked left out). Lowest, so a patch
    release wins over a minor one.

    When nothing inside the range is clean, `fixed_release` is None and
    `fix_choice` records both paths for the developer: `stay`, the release
    inside the range that clears the most (`_best_stay`), and `move`, the
    lowest clean release above the range, with the line `notice`. Every named
    release is assessed the same way (`_assess`).

    No call at all when the reviewed version has no serious advisory. With no
    release list (`releases` None: an oversized packument) nothing is named:
    each advisory still says where it is fixed."""
    out = {"fixed_release": None, "fix_choice": None, "fix_range": fix_range_}
    groups = _known(_serious_groups(advisories), ecosystem, name, version)
    key = _stable_key(ecosystem, version)
    if not groups or key is None or fix_range_ is None or releases is None:
        return out
    now = now or _utcnow()
    check = check or _Checker(ecosystem, name)
    if hasattr(check, "learned"):
        # The reviewed version's own records, every alias of them: what they say of a
        # release stands when OSV cannot be asked about it.
        check.learned += [r for r in records or () if isinstance(r, dict)]
    passed = []
    above = sorted((v for v in releases if (_stable_key(ecosystem, v) or ()) > key),
                   key=lambda v: _stable_key(ecosystem, v))
    inside = [v for v in above if range_admits(ecosystem, fix_range_, v)]
    outside = [v for v in above if v not in inside]

    def named(pair, passed_over=()):
        return (_candidate(ecosystem, pair[0], groups, pair[1], fix_range_, releases, now, passed_over)
                if pair else None)

    found = _first_clean(ecosystem, name, inside, groups, check, passed)
    if found is not None:
        out["fixed_release"] = named(found, passed)
        return out
    # The move is assessed first: it is the one that can clear everything.
    beyond = []
    move = named(_first_clean(ecosystem, name, outside, groups, check, beyond), beyond)
    stay = named(_best_stay(ecosystem, name, inside, groups, check, passed + beyond))
    if stay is not None and stay["checked"] and not (stay["leaves"] or stay["own_advisories"]):
        # A release inside the range with nothing open is the fix, however it was found.
        out["fixed_release"] = dict(stay, passed_over=list(passed))
        return out
    if stay is None and move is None:
        return out
    out["fix_choice"] = {"stay": stay, "move": move,
                         "notice": _line_notice(ecosystem, fix_range_, every, now, move)}
    return out


def _reaged(record, now):
    if not isinstance(record, dict) or not record.get("published_at"):
        return record
    age = _age_days(record["published_at"], now)
    return dict(record, age_days=age, settled=None if age is None else age >= FRESH_VERSION_DAYS)


def reuse_fix_evidence(prior, advisories: list, now=None, releases=None):
    """The stored fix fields of a report, ages brought up to date, when the
    reviewed version's serious advisories and their fixes are the ones they
    were computed for, OSV was asked about every release they name, and each
    is still in the live release list (`releases`, when the refresh has one);
    otherwise None, and the fix is looked for again. The approve-time refresh
    then names what the denial named, with no extra call."""
    if not isinstance(prior, dict) or not isinstance(prior.get("fix_range"), dict):
        return None
    def serious(found):
        return {(a.get("id"), a.get("fixed"), a.get("fixed_after")) for a in found or ()
                if isinstance(a, dict) and a.get("serious")}
    if serious(prior.get("advisories")) != serious(advisories):
        return None
    choice = prior.get("fix_choice")
    named = [prior.get("fixed_release"), *((choice.get("stay"), choice.get("move")) if isinstance(choice, dict)
                                           else ())]
    if any(isinstance(c, dict) and c.get("checked") is not True for c in named):
        return None  # OSV was not asked then: ask now
    if releases is not None and any(isinstance(c, dict) and c.get("version") not in releases for c in named):
        return None  # a named release is no longer live (deprecated, yanked, removed)
    now = now or _utcnow()
    if isinstance(choice, dict):
        choice = dict(choice, stay=_reaged(choice.get("stay"), now), move=_reaged(choice.get("move"), now))
    return {"fixed_release": _reaged(prior.get("fixed_release"), now),
            "fix_choice": choice if isinstance(choice, dict) else None,
            "fix_range": prior["fix_range"]}


def public_advisories(advisories: list) -> list:
    """The advisories as the report stores them (the deciding records dropped)."""
    return [{k: v for k, v in a.items() if not k.startswith("_")} for a in advisories]


def query_osv_batch(ecosystem: str, pairs) -> dict:
    """{(name, version): [advisory ids]} for one chunk of packages.

    One POST to querybatch, at most OSV_BATCH_SIZE queries; the caller chunks
    and counts calls. Results come back aligned with the queries. Raises
    ProviderError on failure, which the caller turns into a denial.
    """
    pairs = list(pairs)
    if len(pairs) > OSV_BATCH_SIZE:
        raise ValueError(f"at most {OSV_BATCH_SIZE} queries per batch")
    if not pairs:
        return {}
    payload = {"queries": [
        {"package": {"name": name, "ecosystem": _OSV_ECOSYSTEM[ecosystem]}, "version": version}
        for name, version in pairs
    ]}
    result = _mandatory_json(OSV_BATCH_URL, data=payload)
    results = (result or {}).get("results")
    if not isinstance(results, list) or len(results) != len(pairs):
        raise ProviderError("OSV batch query returned a malformed response")
    found = {}
    for pair, entry in zip(pairs, results):
        found[pair] = [v["id"] for v in _osv_vulns(entry)]
    return found


def audit_batches(entries):
    """The OSV batch plan for a vetted set, [(ecosystem, pairs), ...].

    Grouped by ecosystem because `query_osv_batch` sends one ecosystem per
    POST, then chunked at OSV_BATCH_SIZE. Entries with an ecosystem OSV does
    not know, or with a missing name or version, are dropped rather than
    raising: vetted.json is durable state and a shape the auditor cannot query
    must not turn every install into an internal failure. The caller checks
    the plan against its call budget BEFORE spending any of it.
    """
    by_ecosystem = {}
    for entry in entries or ():
        if not isinstance(entry, dict):
            continue
        ecosystem = entry.get("ecosystem")
        name, version = entry.get("name"), entry.get("version")
        if ecosystem not in _OSV_ECOSYSTEM or not name or not version:
            continue
        pair = (name, version)
        pairs = by_ecosystem.setdefault(ecosystem, [])
        if pair not in pairs:
            pairs.append(pair)
    plan = []
    for ecosystem in sorted(by_ecosystem):
        pairs = by_ecosystem[ecosystem]
        for start in range(0, len(pairs), OSV_BATCH_SIZE):
            plan.append((ecosystem, pairs[start:start + OSV_BATCH_SIZE]))
    return plan


def audit_vetted(entries):
    """({"eco:name@version": [advisory ids]}, batch calls made).

    Re-asks OSV about versions a human already approved. vetted.json is
    committed and travels with the repo, so an approval made in March installs
    with no network call in July — by which time the version may
    have gained a MAL record. Only packages with at least one advisory appear
    in the mapping. ProviderError propagates: the caller fails closed.
    """
    findings = {}
    calls = 0
    for ecosystem, chunk in audit_batches(entries):
        calls += 1
        for (name, version), ids in query_osv_batch(ecosystem, chunk).items():
            if ids:
                findings[f"{ecosystem}:{name}@{version}"] = ids
    return findings, calls


# ---------------------------------------------------------------------------
# Review creation
# ---------------------------------------------------------------------------

def _retry_command(request, version: str) -> str:
    name = request.display_name
    if request.operation == "manager-pin":
        # The project's own pinned package manager (pnpm, Yarn): the command that needed it
        # is the one to retry. `npm install pnpm@<version>` would install the manager into
        # the project.
        return request.original_command
    if getattr(request, "rerun", ""):
        # A pnpm, Bun or Yarn install of the manifest alone: the same install once approved,
        # with the manager, lock and flags it was run with.
        return request.rerun
    # Where the command records the package (`-D`, `--no-save`, `--group=lint`), as written:
    # without it the retry records the package in the main dependencies instead.
    where = "".join(f" {flag}" for flag in getattr(request, "save_flags", ()))
    if request.ecosystem == "npm":
        spec = f"{name}@{version}"
        # Retry with the manager that was run: `npm install` in a pnpm, Bun or Yarn
        # project writes a second lock and installs a tree nobody reviewed. A manifest
        # dependency is named `npm` whatever installs it, and carries that manager apart.
        manager = getattr(request, "retry_manager", "") or request.manager
        tool = manager.split()[0]
        if manager in ("pnpm create", "bun create"):
            return request.original_command  # names the initializer, not the package
        if tool in ("pnpm", "pnpx", "pnx"):
            return f"pnpm dlx {spec}" if request.operation == "exec" else f"pnpm add {spec}{where} --ignore-scripts"
        if tool in ("bun", "bunx"):
            return f"bunx {spec}" if request.operation == "exec" else f"bun add {spec}{where} --ignore-scripts"
        if tool == "yarn":
            if manager == "yarn classic" and request.operation != "exec":
                return f"yarn add {spec}{where} --ignore-scripts"  # --mode=skip-build is Berry's
            return f"yarn dlx {spec}" if request.operation == "exec" else f"yarn add {spec}{where} --mode=skip-build"
        if request.operation == "exec":
            return f"npx {spec}"
        # Scripts off only when the command wrote it (`PackageRequest.ignore_scripts`).
        return f"npm install {spec}{where}" + (" --ignore-scripts" if getattr(request, "ignore_scripts", False) else "")
    if request.operation == "tool":
        return f"uvx {name}@{version}"  # the parser refuses an extra here
    # The extras as written (`uvicorn[standard]`): a retry without them installs less
    # than was asked. Quoted for the shell, since zsh reads `[...]` as a glob; a plain
    # `name==version` needs no quotes and gets none.
    spec = shlex.quote(f"{name}{getattr(request, 'extras', '')}=={version}")
    if getattr(request, "launcher", ""):
        # The pip the command ran (`env/bin/pip install`, `bench pip install`), with the
        # environment it chose: a bare `pip` may be missing, or another environment's.
        return f"{request.launcher} {spec}{where}"
    if request.operation == "tool-install":
        return f"uv tool install {spec}"
    if request.manager == "uv" and request.operation == "add":
        return f"uv add {spec}{where}"
    if request.manager in ("uv pip", "bench pip"):
        return f"{request.manager} install {spec}{where}"
    if request.operation == "run-with":
        return f"uv run --with {spec} <script>"
    return f"pip install {spec}{where}"


_FROM_PROJECT = object()


def reviewed_python(report: dict) -> tuple | None:
    """The Python a stored report judged the wheels against (the project's,
    or an interpreter assumed when the project names none), or None."""
    return _version_pair((report.get("evidence") or {}).get("target_python"))


def reviewed_python_source(report: dict) -> str | None:
    """Where that Python came from (`PYTHON_SOURCES`), or None."""
    source = (report.get("evidence") or {}).get("target_python_source")
    return source if source in PYTHON_SOURCES and reviewed_python(report) is not None else None


def gather(request, root=None, project=None, python=_FROM_PROJECT, environments=(),
           python_source=None, uv_project=False, range_override=None, prior_evidence=None) -> dict:
    """The whole review in one pass: registry, then OSV, for one request.

    Returns the evidence the report carries -- `version`, `mandatory`,
    `evidence`, `provenance`, `reputation`, `release_continuity`,
    `hard_findings`, `risk_signals` -- without writing anything.
    `create_review` wraps it into an immutable report; the approve gate calls
    it again for a fresh view, because a report is a record of what was true
    at review time, not now.

    A wheel is judged against the interpreter of the project the command
    acts on: `project` is the command's directory, `root` the guarded
    project, which bounds the search for it and stands in when no directory
    is named. `environments` are the Python environments the command names
    outside the tree (`project_interpreter`). `python` overrides all three:
    the approve-time refresh passes the interpreter the review used and
    where it came from (`reviewed_python`, `reviewed_python_source`), so the
    prompt judges what the review judged, and nothing is probed again.

    With no Python known either way, a release that has only
    interpreter-specific wheels is judged against the interpreter the
    installer most likely runs. For a uv command (a request whose manager is
    uv's, or `uv_project`: a dependency of the uv project the command syncs)
    that is the one `uv python find` names in the project (`uv_python`);
    otherwise, or when uv does not answer, the `python3` on PATH
    (`path_python`). The report records the interpreter and its source in
    `target_python` and `target_python_source`; with neither probe answering,
    the Python stays unknown.

    The fix of a serious advisory is looked for inside the range the project
    declares for the package (`fix_range`, read from `project`, else `root`).
    The approve-time refresh passes the stored report's `evidence` as
    `prior_evidence` and its range as `range_override`: the fix it named is
    kept while the advisories are the same, so the prompt names what the
    denial named, with no extra call.
    """
    mandatory = {
        "registry": {"ok": False},
        "osv": {"ok": False, "ids": [], "malware_ids": []},
    }
    evidence = {
        "package_created_at": None,
        "version_published_at": None,
        "last_published_at": None,
        "repository_url": None,
        "maintainers": [],
        "publisher": None,
        "trusted_publisher": None,
        "install_scripts": [],
        "deprecated": None,
        "license": None,
        "license_class": None,
        "dependency_count": None,
        "release_count": None,
        "package_age_days": None,
        "version_age_days": None,
        "integrity": None,
        "distribution": None,
        "npm_weekly_downloads": None,
        "known_vulnerabilities": [],
        "advisories": [],
        "fixed_release": None,
        "fix_choice": None,
        "fix_range": None,
        "cooldown": None,
        "cooldown_unavailable": None,
        "settled_release": None,
        "target_python": None,
        "target_python_source": None,
    }
    provenance = None
    reputation = None
    continuity = None
    hard_findings = []
    risk_signals = []
    version = None
    try:
        if request.ecosystem == "npm":
            version, found, provenance, risk, repository, continuity, history, releases, every = \
                _vet_npm(request, mandatory)
            pypi_extra = None
        else:
            assume = None
            if python is _FROM_PROJECT:
                guarded = root if root is not None else _default_root()
                directory = project if project is not None else guarded
                python, python_source = project_interpreter(directory, stop=guarded,
                                                            environments=tuple(environments))
                uv = uv_project or str(getattr(request, "manager", "") or "").startswith("uv")

                def assume():
                    found = uv_python(directory) if uv else None
                    if found is not None:
                        return found, "uv-python-find"
                    found = path_python()
                    return (found, "path-python3") if found is not None else (None, None)
            version, found, provenance, risk, pypi_extra = _vet_pypi(request, mandatory, python,
                                                                     python_source, assume)
            repository = pypi_extra["repository"]
            releases, every = pypi_extra["releases"], pypi_extra["every"]
            history = True
        evidence.update(found)
        risk_signals.extend(risk)
        risk_signals.extend(_metadata_signals(evidence, provenance))
        osv_name = request.display_name if request.ecosystem == "npm" else request.name
        records = _osv_records(request.ecosystem, osv_name, version)
        ids, details = _osv_ids(records)
        malware_ids = [i for i in ids if i.startswith("MAL-")]
        mandatory["osv"] = {"ok": True, "ids": ids, "malware_ids": malware_ids}
        evidence["known_vulnerabilities"] = [d for d in details if not d["id"].startswith("MAL-")]
        # Evidence, never a verdict: the tier still reads every OSV id below.
        try:
            advisories = osv_advisories(request.ecosystem, osv_name, version, records)
            evidence["advisories"] = public_advisories(advisories)
            reused = reuse_fix_evidence(prior_evidence, evidence["advisories"], releases=releases)
            if reused is None and prior_evidence is not None and not isinstance(range_override, dict):
                # A refresh of a review stored without a range (written before the
                # field): the project is not read here, so no fix is named.
                reused = {"fixed_release": None, "fix_choice": None, "fix_range": None}
            if reused is None:
                if not isinstance(range_override, dict):
                    directory = project if project is not None else root
                    range_override = fix_range(request.ecosystem, osv_name, version, directory, root)
                reused = fix_evidence(request.ecosystem, osv_name, version, advisories, releases, every,
                                      range_override, records=records)
            evidence.update(reused)
        except _SHAPE_ERRORS:
            evidence["advisories"] = []
            evidence.update(fixed_release=None, fix_choice=None, fix_range=None)
        if malware_ids:
            hard_findings.append(f"OSV malware record(s) for exact version: {', '.join(malware_ids)}")
        elif evidence["known_vulnerabilities"]:
            risk_signals.append(
                f"{len(evidence['known_vulnerabilities'])} known OSV vulnerability record(s) for this exact version"
            )
        # After the mandatory providers, never instead of them: a
        # malware record above already decided, and the tier is only computed
        # for a package that exists and has been asked of OSV.
        if not malware_ids:
            trust = trusted_catalog.lookup(request.ecosystem, request.name, request.registry,
                                           evidence.get("repository_url"))
            period = "weekly" if request.ecosystem == "npm" else "monthly"
            try:
                if trust["status"] == "trusted":
                    reputation = _catalog_reputation(trust, request, evidence, provenance, ids, pypi_extra,
                                                     continuity)
                elif request.ecosystem == "npm":
                    reputation = _reputation_npm(request.display_name, evidence, provenance, ids, repository,
                                                 continuity, read_manifest=history, version=version)
                else:
                    reputation = _reputation_pypi(request.name, evidence, ids, repository, pypi_extra["yanked"])
            except _SHAPE_ERRORS as exc:
                # An optional provider can only make a package
                # unresolved. A malformed answer is not a reason to deny every
                # install, and never a reason to call it established.
                reputation = _empty_reputation()
                reputation["unmet"] = [f"reputation evidence was malformed ({type(exc).__name__})"]
            _apply_trust(reputation, trust, evidence, risk_signals)
            if not history:
                # Never established: the ages, the release count and the
                # settled release the tier reads are unknown.
                reputation["tier"] = "unresolved"
                reputation["unmet"].insert(0, HISTORY_TOO_LARGE)
            if reputation.get("lookalike_of"):
                risk_signals.append(
                    f"name is one edit from '{reputation['lookalike_of']}', which has at least "
                    f"{LOOKALIKE_DOWNLOAD_RATIO}x its {period} downloads (possible lookalike)"
                )
    except HardDeny as exc:
        hard_findings.append(str(exc))
    except ProviderError as exc:
        hard_findings.append(f"mandatory provider failure: {exc}")
    except _SHAPE_ERRORS as exc:
        # Registry metadata of the wrong shape is a failed mandatory
        # check, reported as one -- not an internal failure of the hook.
        hard_findings.append(f"mandatory provider returned malformed evidence ({type(exc).__name__})")
    return {
        "version": version,
        "mandatory": mandatory,
        "evidence": evidence,
        "provenance": provenance,
        "reputation": reputation,
        "release_continuity": continuity,
        "hard_findings": hard_findings,
        "risk_signals": risk_signals,
    }


def create_review(request, root, session_id: str | None = None, project=None,
                  environments=(), uv_project=False) -> dict:
    """Vet one package request, write the review report, return it.

    `session_id` (from the hook event) lets the Stop hook find reviews that
    were opened in the current session and are still unresolved. `project`
    is the directory the command runs in, `environments` the outside
    environments it names and `uv_project` whether the request is a
    dependency of the uv project it syncs (see `gather`); the report is
    written under `root`.
    """
    review_id = store.new_review_id()
    found = gather(request, root, project=project, environments=environments, uv_project=uv_project)
    version = found["version"]
    mandatory, evidence, provenance = found["mandatory"], found["evidence"], found["provenance"]
    hard_findings, risk_signals = found["hard_findings"], found["risk_signals"]

    verdict = "hard_deny" if hard_findings else "review_required"
    resolved_version = version or request.exact_version or request.requested_spec or "unresolved"
    report = {
        "schema_version": store.SCHEMA_VERSION,
        "review_id": review_id,
        "created_at": store.utcnow(),
        "session_id": session_id if isinstance(session_id, str) and session_id else None,
        "request": {
            "manager": request.manager,
            "operation": request.operation,
            "original_package": request.display_name,
            "requested_spec": request.requested_spec,
        },
        "resolved_identity": {
            "ecosystem": request.ecosystem,
            "name": request.name,
            "version": resolved_version,
            "registry": request.registry,
        },
        "mandatory_checks": mandatory,
        "evidence": evidence,
        "optional_checks": {
            "openssf_scorecard": None,
            "provenance": provenance,
            "reputation": found["reputation"],
            "release_continuity": found["release_continuity"],
        },
        "hard_findings": hard_findings,
        "risk_signals": risk_signals,
        "verdict": verdict,
        "retry_command": _retry_command(request, version) if version else None,
    }
    store.write_report(root, report)
    return report
