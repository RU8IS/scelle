# Scellé

**Find code that ships in a release but isn't in the public source.** Prototype. The name is French for "sealed".

[Watch the video (37 s, no sound)](docs/scelle.mp4)

In 2024, a backdoor was slipped into xz, a compression tool found on countless Linux systems. The script that activated it was not in the public source code, only in the published release. It was found after an engineer [looked into SSH logins taking 0.807 s instead of 0.299 s](https://www.openwall.com/lists/oss-security/2024/03/29/4).

Scellé compares a release with its source, sets aside ordinary differences and explains the rest.

## Results

**The xz attack, replayed** on version 5.6.0 (231 files added or changed): 2 alerts, both correct.

| Score | File | |
|---:|---|---|
| 100 | `m4/build-to-host.m4` | the malicious script |
| 95 | `configure` | the script generated from it |

**Check on 10 clean releases** never used to tune the tool (xz, expat, pcre2, libarchive, libffi, nghttp2, htop, tmux, libevent): 0 alerts, and 2 files marked "to review" when the previous release is supplied.

Raw outputs: [replay](docs/evidence/replay.txt), [versions used for tuning](docs/evidence/tuning.txt), [clean releases](docs/evidence/clean-releases.txt).

## Install

You need:

- [Node.js](https://nodejs.org) 22 or later (`node --version` to check)
- the `xz` command, only for `.tar.xz` archives: `apt install xz-utils` on Debian and Ubuntu, `brew install xz` on macOS

There are no other dependencies.

```sh
git clone https://github.com/RU8IS/scelle.git
cd scelle
npm install -g .
scelle --help
```

To run it without a global install, replace `scelle` with `node src/cli.mjs`. To uninstall, run `npm uninstall -g scelle`.

## Use

**Replay the 2024 attack.** Downloads about 6 MB and executes nothing.

```sh
scelle replay
```

**Check a release.** You need two archives: the release published by the project, and the source for the same version. On GitHub, the source is the "Source code (tar.gz)" file on the release page.

```sh
scelle compare project-1.1.tar.gz --source source-1.1.tar.gz --previous project-1.0.tar.gz
```

`--previous` is the release before it. It is optional, but it removes most of the noise.

| Level | Score | Meaning |
|---|---:|---|
| `ALERT` | 70 to 100 | several unusual behaviors together: read this file before installing |
| `REVIEW` | 35 to 69 | worth a look, often harmless |
| `LOW` | under 35 | for information |

Add `--json` for machine-readable output. The exit code is 0 with no alert, 1 with at least one alert and 2 on error, so it can be used in CI.

Archives are read in memory: nothing is extracted or executed.

**Behind a proxy**, set `NODE_USE_ENV_PROXY=1` before `scelle replay`.

## Develop

```sh
node --test
```

The rules are in [src/rules.mjs](src/rules.mjs).

## Limits

- **The rules were written knowing the xz attack.** The replay shows they find it again, not that they would find a different one.
- An attacker who knows the rules can work around them.
- A trap placed in the public source itself is not detected.
- Only build scripts are examined (shell, autotools, make, CMake). Not npm, PyPI, C code or binary files.
- If the previous release was already compromised, suspicious files are listed separately as already present.
- An alert is a difference to investigate, not proof of an attack.

## Prior art

[LastPyMile](https://github.com/assuremoss/lastpymile) compares PyPI packages with their source, and [reproduce](https://socket.dev/blog/vlt-launches-reproduce) rebuilds npm packages.

[MIT License](LICENSE)
