"""Rules for URI patterns."""

from __future__ import annotations

import difflib
import re
import unicodedata
from collections import Counter
from collections.abc import Iterator

from redfish_profile_lint.jsonloc import join
from redfish_profile_lint.models import Diagnostic, RuleId, Severity
from redfish_profile_lint.profile import Profile, as_dict, as_list, conditions, version_of

PLACEHOLDER = re.compile(r"\{([^}]*)\}")
MIN_PROTOCOL = (1, 6, 0)


def _shape(uri: str) -> str:
    return PLACEHOLDER.sub("{}", uri)


def _bad_chars(uri: str) -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in uri if ord(c) > 126 or ord(c) < 33
                   or unicodedata.category(c) in ("Cc", "Cf")})


def protocol_version(p: Profile, seen: frozenset = frozenset()) -> tuple[tuple[int, ...] | None, str]:
    """The effective Protocol MinVersion, inherited through RequiredProfiles."""
    own = version_of(as_dict(p.data.get("Protocol")).get("MinVersion"))
    best, src = own, p.file_path
    for req in p.required:
        if req.file_path in seen:
            continue
        v, s = protocol_version(req, seen | {p.file_path})
        if v and (best is None or v > best):
            best, src = v, s
    return best, src


def uri_sites(p: Profile) -> Iterator[tuple[str, str, list]]:
    for r in p.resource_entries():
        if isinstance(r.body.get("URIs"), list):
            yield r.name, join(r.pointer, "URIs"), r.body["URIs"]
        for ptr, body in [(r.pointer, r.body), *((q.pointer, q.body) for q in p.property_entries(r))]:
            for cptr, c in conditions(body, ptr):
                if isinstance(c.get("URIs"), list):
                    yield r.name, join(cptr, "URIs"), c["URIs"]


def uri_pattern_defect(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.URI_PATTERN_DEFECT
    latest = p.schemas.latest_profile_schema
    sites = list(uri_sites(p))
    if sites:
        ver, src = protocol_version(p)
        if ver is None or ver < MIN_PROTOCOL:
            shown = ".".join(map(str, ver)) if ver else "unset (defaults to 1.0.0)"
            origin = "" if src == p.file_path else f", inherited from {src}"
            yield p.diag(rule, Severity.ERROR, sites[0][1], shown,
                         latest.evidence("/properties/Protocol/properties/MinVersion"),
                         f"URI patterns require Protocol MinVersion 1.6 or higher; the effective value is "
                         f"{shown}{origin}.",
                         "Set Protocol.MinVersion to \"1.6\" or later, or remove the URI patterns.")

    product = p.data.get("ProfileType") == "Product"
    for resource, ptr, uris in sites:
        known = p.schemas.uris(resource)
        exact = {u.pattern: u for u in known}
        shapes = {_shape(u.pattern): u for u in known}
        for i, uri in enumerate(as_list(uris)):
            if not isinstance(uri, str):
                continue
            uptr = join(ptr, i)
            bad = _bad_chars(uri)
            if bad:
                clean = "".join(c for c in uri if 32 < ord(c) < 127)
                yield p.diag(rule, Severity.ERROR, uptr, uri, latest.evidence("/definitions/URIs"),
                             f"URI contains invisible or non-ASCII characters: {', '.join(bad)}.",
                             f"Use the plain ASCII URI \"{clean}\".")
                continue
            if product and uri.startswith("^") and uri.endswith("$"):
                continue
            dup = sorted(n for n, c in Counter(PLACEHOLDER.findall(uri)).items() if c > 1)
            match = exact.get(uri) or shapes.get(_shape(uri))
            if dup:
                ev = match.evidence if match else latest.evidence("/definitions/URIs")
                fix = f"Use \"{match.pattern}\"." if match and match.pattern != uri else \
                    "Give each placeholder a unique name."
                yield p.diag(rule, Severity.ERROR, uptr, uri, ev,
                             f"URI reuses placeholder {', '.join('{' + d + '}' for d in dup)}.", fix)
                continue
            if not known or uri in exact:
                continue
            if match:
                yield p.diag(rule, Severity.WARNING, uptr, uri, match.evidence,
                             f"URI placeholder names differ from the {resource} CSDL pattern {match.pattern}.",
                             f"Use \"{match.pattern}\".")
                continue
            close = difflib.get_close_matches(uri, list(exact), n=1, cutoff=0.0)[0]
            yield p.diag(rule, Severity.ERROR, uptr, uri, exact[close].evidence,
                         f"URI does not match any {resource} CSDL URI pattern.",
                         f"Use a defined pattern such as \"{close}\".")
