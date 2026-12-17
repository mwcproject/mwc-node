# Arti vendor patches

Reviewed against the published Arti 0.49.0 crates at source commit
[`1feb307b60d84e6e87d5477728d2465b785e2f42`](https://gitlab.torproject.org/tpo/core/arti/-/tree/1feb307b60d84e6e87d5477728d2465b785e2f42).

| Patch | Status in the Arti 0.49 dependency stack | Action |
| --- | --- | --- |
| `saturating-time` | `tor-netdoc` 0.49.0 still requires `saturating-time` 0.6.0. Its limit search handles unchanged clock values and its arithmetic uses lazy fallbacks. | Continue using the fixed registry release. |
| `tor-ptmgr` | The published 0.49.0 `src/ipc.rs` is unchanged from 0.48.0. Quiet transport children can remain running after shutdown. | Keep the process supervisor and regression test in the vendored 0.49.0 crate. |

The two former `saturating-time` regression tests (100 ns clock precision and
lazy limit evaluation) were run against a temporary copy of published 0.6.0,
without any runtime code changes. Both passed, as did its existing unit tests
and documentation tests. This simulates the Windows rounding behavior on other
platforms; it does not replace a native Windows build.

See [`tor-ptmgr/MWC-PATCH.md`](tor-ptmgr/MWC-PATCH.md) for the retained patch and
its removal criteria. The node's existing ten-second Arti runtime shutdown
allowance remains in place for its bounded transport cleanup.
