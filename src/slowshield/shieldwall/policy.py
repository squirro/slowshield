"""The leader's policy on a follower: what a bundle may change, and the config the follower then runs with.

The follower merges the leader's bundle into its own config (`effective`):

- **Stricter wins** against the policy keys this instance sets itself (`LoadedConfig.explicit`); its defaults don't
  count. Its own exceptions keep their authority over the leader's default delay, but a stricter rule from the
  leader for the same package still applies.
- **The floor** (`shieldwall.min_delay_days`, 1 day by default) bounds every delay from the leader, exceptions for
  single versions included. With `shieldwall.exceptions_below_floor = "online"` the leader's exceptions go below it
  while the leader is online (a sync within ONLINE_WINDOW); its default delay never does.
- **Fast-tracks** from the leader (versions released before their delay is up, each decided with a reason in its UI)
  apply here too, floor or not, unless `shieldwall.fast_tracks` is off. A new one loosens the policy, so it waits out
  the hold-down like any loosening; a revoked one is gone at once.

A bundle that loosens what applies now (`loosens`) waits out a hold-down; meanwhile the stricter of both applies
(`tightest`). Tightening never waits.
"""

from __future__ import annotations

import dataclasses
import logging
import math
from dataclasses import dataclass
from typing import Any

import msgspec

from slowshield.config import ECOSYSTEMS, ExceptionRule, LoadedConfig, OciUpstream, rule_tables

log = logging.getLogger(__name__)

POLICY_HOLD = 3600.0  # seconds a loosening policy waits before it applies
ONLINE_WINDOW = 900.0  # a leader synced with this recently is online (exceptions_below_floor = "online")
MAX_DELAY_DAYS = 3650.0


class BundleError(ValueError):
    pass


class Bundle(msgspec.Struct, forbid_unknown_fields=False):
    version: int
    default_delay_days: float
    fail_open: bool
    enforce_age_on_download: bool
    issued: float = 0.0
    fail_open_by_ecosystem: dict[str, bool] = {}
    exceptions: list[ExceptionRule] = []
    fast_tracks: list[tuple[str, str, str]] = []  # (ecosystem, package, version), as the leader keeps them

    @classmethod
    def parse(cls, doc: Any) -> Bundle:
        """A bundle from the leader, checked: a signed bundle can still carry nonsense. Settings for an ecosystem
        this instance doesn't know (a newer leader's) are skipped with a warning; the rest applies."""
        doc, unknown = _known_ecosystems_only(doc)
        try:
            b = msgspec.convert(doc, cls, strict=True)
        except msgspec.ValidationError as exc:
            raise BundleError(f"malformed policy: {exc}") from exc
        delays = [b.default_delay_days, *(e.delay_days for e in b.exceptions)]
        if not all(math.isfinite(d) and 0 <= d <= MAX_DELAY_DAYS for d in delays):
            raise BundleError("policy delay out of range")
        if len(b.exceptions) > 10_000 or len(b.fast_tracks) > 10_000 or b.version < 1:
            raise BundleError("policy out of bounds")
        if not all(all(0 < len(part) <= 300 for part in key) for key in b.fast_tracks):
            raise BundleError("malformed fast-track")
        if unknown:
            log.warning(
                "the leader's policy has settings for an ecosystem this instance doesn't know: skipped, the rest "
                "applies",
                extra={"ecosystems": unknown},
            )
        return b

    def to_json(self) -> str:
        return msgspec.json.encode(self).decode()

    @classmethod
    def from_json(cls, text: str) -> Bundle:
        return msgspec.json.decode(text, type=cls)

    def fail_open_for(self, eco: str) -> bool:
        return self.fail_open_by_ecosystem.get(eco, self.fail_open)


def _known_ecosystems_only(doc: Any) -> tuple[Any, list[str]]:
    """The bundle without the per-ecosystem `fail_open` and the exceptions of ecosystems this instance doesn't know,
    and those ecosystems' names (shortened, at most 20). Anything else is left for `Bundle.parse` to check."""
    if not isinstance(doc, dict):
        return doc, []
    doc, unknown = dict(doc), set()
    per_eco = doc.get("fail_open_by_ecosystem")
    if isinstance(per_eco, dict):
        unknown |= {k for k in per_eco if k not in ECOSYSTEMS}
        doc["fail_open_by_ecosystem"] = {k: v for k, v in per_eco.items() if k in ECOSYSTEMS}
    rules = doc.get("exceptions")
    if isinstance(rules, list):

        def foreign(rule: Any) -> bool:
            eco = rule.get("ecosystem") if isinstance(rule, dict) else None
            return isinstance(eco, str) and eco not in ECOSYSTEMS

        unknown |= {r["ecosystem"] for r in rules if foreign(r)}
        doc["exceptions"] = [r for r in rules if not foreign(r)]
    fast = doc.get("fast_tracks")
    if isinstance(fast, list):
        theirs = {k[0] for k in fast if isinstance(k, list) and k and isinstance(k[0], str) and k[0] not in ECOSYSTEMS}
        unknown |= theirs
        doc["fast_tracks"] = [
            k for k in fast if not (isinstance(k, list) and k and isinstance(k[0], str) and k[0] in theirs)
        ]
    return doc, sorted(str(e)[:40] for e in unknown)[:20]


@dataclass(slots=True)
class _Rules:
    """A bundle's delays as lookup tables (names normalised by the follower's own registry settings)."""

    default: float
    pkg: dict[tuple[str, str], float]
    ver: dict[tuple[str, str, str], float]

    @classmethod
    def of(cls, b: Bundle, oci: OciUpstream, floor: float = 0.0) -> _Rules:
        """`floor`: the default delay as a follower applies it (never below its floor)."""
        pkg, ver = rule_tables(b.exceptions, oci)
        return cls(max(b.default_delay_days, floor), pkg, ver)

    def rule(self, key: tuple[str, ...]) -> float | None:
        """The rule that applies to a package (eco, name) or a version (eco, name, version), if any."""
        if len(key) == 3:
            v = self.ver.get(key)
            if v is not None:
                return v
        return self.pkg.get((key[0], key[1]))

    def delay(self, key: tuple[str, ...]) -> float:
        v = self.rule(key)
        return self.default if v is None else v

    def keys(self) -> set[tuple[str, ...]]:
        return {*self.pkg, *self.ver}


def loosens(old: Bundle, new: Bundle, oci: OciUpstream, floor: float = 0.0) -> list[str]:
    """What in `new` is looser than `old`: a lower delay anywhere, fail-open turned on, or the download check off.
    `floor` is the follower's: a package without an exception gets the default at the floor at least, so a new
    exception below it loosens even when the leader's own default is lower still (it can apply as it is, with
    `exceptions_below_floor`)."""
    a, b = _Rules.of(old, oci, floor), _Rules.of(new, oci, floor)
    out: list[str] = []
    if b.default < a.default:
        out.append(f"default delay {a.default:g} → {b.default:g} days")
    out.extend(
        f"{'/'.join(key)}: {a.delay(key):g} → {b.delay(key):g} days"
        for key in sorted(a.keys() | b.keys())
        if b.delay(key) < a.delay(key)
    )
    out.extend(f"fail open for {eco}" for eco in ECOSYSTEMS if new.fail_open_for(eco) and not old.fail_open_for(eco))
    out.extend(f"fast-track {'/'.join(key)}" for key in sorted(set(new.fast_tracks) - set(old.fast_tracks)))
    if old.enforce_age_on_download and not new.enforce_age_on_download:
        out.append("no age check on downloads")
    return out


def tightest(old: Bundle, new: Bundle, oci: OciUpstream, floor: float = 0.0) -> Bundle:
    """The stricter of two bundles, value by value, carrying `new`'s version. `floor` as for `loosens`: a new
    exception is held at the floored default until its hold-down is over."""
    a, b = _Rules.of(old, oci, floor), _Rules.of(new, oci, floor)
    rules = [
        ExceptionRule(ecosystem=key[0], package=key[1], version=key[2] if len(key) == 3 else None,  # ty: ignore[invalid-argument-type]
                      delay_days=max(a.delay(key), b.delay(key)))
        for key in sorted(a.keys() | b.keys())
    ]  # fmt: skip
    return Bundle(
        version=new.version,
        issued=new.issued,
        default_delay_days=max(a.default, b.default),
        fail_open=old.fail_open and new.fail_open,
        fail_open_by_ecosystem={eco: old.fail_open_for(eco) and new.fail_open_for(eco) for eco in ECOSYSTEMS},
        enforce_age_on_download=old.enforce_age_on_download or new.enforce_age_on_download,
        exceptions=rules,
        fast_tracks=sorted(set(old.fast_tracks) & set(new.fast_tracks)),
    )


def effective(local: LoadedConfig, bundle: Bundle, *, online: bool = False) -> LoadedConfig:
    """This instance's config with the leader's policy merged in. `online`: the last sync with the leader is recent
    (ONLINE_WINDOW); with `shieldwall.exceptions_below_floor = "online"`, the leader's exceptions then apply as they
    are, below the floor too. Its default delay is always floored."""
    raw = local.raw
    floor = raw.shieldwall.min_delay_days
    exceptions_floor = 0.0 if online and raw.shieldwall.exceptions_below_floor == "online" else floor
    oci = raw.upstreams.oci
    own_default = raw.default_delay_days if "default_delay_days" in local.explicit else None
    mine = _Rules.of(Bundle(version=1, default_delay_days=0, fail_open=True, enforce_age_on_download=False,
                            exceptions=raw.exceptions), oci)  # fmt: skip
    theirs = _Rules.of(bundle, oci)

    def merged(key: tuple[str, ...]) -> float:
        own, leader = mine.rule(key), theirs.rule(key)
        if leader is not None:
            leader = max(leader, exceptions_floor)
        if own is not None:  # this instance's exception: the leader's default can't loosen or tighten it
            return own if leader is None else max(own, leader)
        assert leader is not None  # noqa: S101 - keys come from either side's rules
        return max(leader, own_default or 0.0)

    pkg = {key: merged(key) for key in {*mine.pkg, *theirs.pkg}}
    ver = {key: merged(key) for key in {*mine.ver, *theirs.ver}}
    default = max(bundle.default_delay_days, floor, own_default or 0.0)

    own_fail_open = raw.fail_open if "fail_open" in local.explicit else True
    upstreams = raw.upstreams
    for eco in ECOSYSTEMS:
        up = getattr(upstreams, eco)
        own = up.fail_open if up.fail_open is not None else own_fail_open
        upstreams = msgspec.structs.replace(
            upstreams, **{eco: msgspec.structs.replace(up, fail_open=own and bundle.fail_open_for(eco))}
        )
    enforce = bundle.enforce_age_on_download or (
        raw.enforce_age_on_download if "enforce_age_on_download" in local.explicit else False
    )
    new_raw = msgspec.structs.replace(
        raw,
        default_delay_days=default,
        fail_open=own_fail_open and bundle.fail_open,
        enforce_age_on_download=enforce,
        upstreams=upstreams,
        exceptions=[
            ExceptionRule(ecosystem=k[0], package=k[1], version=k[2] if len(k) == 3 else None, delay_days=d)  # ty: ignore[invalid-argument-type]
            for k, d in sorted({**pkg, **ver}.items())
        ],
    )
    fast = frozenset(bundle.fast_tracks) if raw.shieldwall.fast_tracks else frozenset()
    return dataclasses.replace(local, raw=new_raw, _pkg_rules=pkg, _ver_rules=ver, _fast=local._fast | fast)


def describe(local: LoadedConfig, bundle: Bundle | None) -> list[dict[str, Any]]:
    """The policy for the Shield wall page: each key as this instance sets it (None: not set), as the leader sets it,
    and what applies."""
    raw = local.raw
    eff = effective(local, bundle).raw if bundle is not None else raw
    return [
        {
            "key": key,
            "local": getattr(raw, key) if key in local.explicit else None,
            "leader": getattr(bundle, key) if bundle is not None else None,
            "applied": getattr(eff, key),
        }
        for key in ("default_delay_days", "fail_open", "enforce_age_on_download")
    ]
