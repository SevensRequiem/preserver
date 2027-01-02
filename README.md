<p align="center"><img src=".github/banner.gif" width="840" alt="preserver"></p>
<p align="center">
  <a href="https://ko-fi.com/C0C313F6NI"><img src="https://raw.githubusercontent.com/SevensRequiem/SevensRequiem/main/button-kofi.gif" width="416" alt="ko-fi"></a>
  <a href="https://requiem.moe"><img src="https://raw.githubusercontent.com/SevensRequiem/SevensRequiem/main/button-site.gif" width="416" alt="requiem.moe"></a>
</p>
<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/SevensRequiem/preserver/ci.yml?style=flat-square&labelColor=0b0d17&label=ci" alt="ci">
  <img src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-b48cff?style=flat-square&labelColor=0b0d17" alt="license">
  <img src="https://img.shields.io/github/last-commit/SevensRequiem/preserver?style=flat-square&labelColor=0b0d17&color=8cd8f0" alt="last commit">
</p>

# preserver

Backs up GitHub repos, local folders and public archives to drives you own. Runs on Linux; Windows support is unfinished.

- [age](https://age-encryption.org)-encrypted backups; restoring needs `identity.age` (on the drive) and your password
- mirrors sources, specs, distro ISOs, Kiwix wikis, maps and AI models
- checks upstream signatures or checksums; without either, trusts on first use
- a daemon queues jobs and copies to other drives; CLI, tray, GUI

## How to

Needs Rust 1.95+, systemd, udisks2, `git`, a signed-in `gh` and an SSH key GitHub accepts, or `transport = "https"`.

```sh
git clone https://github.com/SevensRequiem/preserver && cd preserver && ./install.sh
install -Dm600 docs/config.example.toml ~/.config/preserver/config.toml
preserver drives     # find your backup drive's filesystem id
$EDITOR ~/.config/preserver/config.toml   # set owners and primary_uuid
preserver init && preserver personal      # choose the restore password, first backup
```

<details>
<summary><b>Usage</b>: every command</summary>

`personal`, `public`, `kit`, `copy` and `verify` queue a job when the daemon runs; `--foreground` runs it in the terminal.

**Backup and restore**

| command | what it does |
|---|---|
| `preserver init [--import IDENTITY_AGE]` | create the age key, or import an `identity.age` |
| `preserver personal [--local-only] [--transport ssh\|https] [--foreground]` | back up GitHub repos and local folders |
| `preserver restore FILE DIR` | restore `.bundle.age` or `.tar.zst.age`; `Dnn` needs `L0` |

**Public archive** ([sets and sources](catalog.toml), [design](docs/design.md))

| command | what it does |
|---|---|
| `preserver public [SETS...] [--foreground]` | mirror the named sets, or all of them |
| `preserver public --list` | catalog sets, sizes and what the primary holds |
| `preserver public [SETS...] --dry-run` | print what would be fetched, download nothing |
| `preserver public [SETS...] --first-pass` | run in catalog order instead of by priority |
| `preserver public [SETS...] --recheck` | download files that failed verification before again |
| `preserver kit [--dry-run] [--foreground]` | fetch and verify the recovery kit's inputs |
| `preserver serve --bind ADDR[:PORT] [--tree SET/SOURCE]... [--hours N]` | serve repo trees over plain HTTP; trusted LANs only |
| `preserver write-iso ISO [DRIVE]` | overwrite a disk with a verified ISO; bare lists disks |

A changed unsigned download is flagged. To accept it, delete its line in `~/.local/state/preserver/tofu.json`, then run `preserver public --recheck`.

**Copies**

| command | what it does |
|---|---|
| `preserver copy TARGET` | copy to a directory, filesystem id or label |
| `preserver copy TARGET -t HH:MM:SS` | save a rule that repeats the copy |
| `preserver copy TARGET --sets A,B` | choose sets, `user-models`, `kit`, `personal`; `-name` excludes |
| `preserver copy TARGET --size 32G` | use at most this much of the target |
| `preserver copy TARGET --dry-run` | print the plan, write nothing |
| `preserver copy TARGET --foreground` | run in the terminal |
| `preserver copy --list` | rules, last and next runs, and copy jobs |
| `preserver copy --edit ID [--sets A,B] [-t HH:MM:SS] [--size N\|off]` | change a saved rule |
| `preserver copy --rule ID [--foreground]` | run a saved rule now |
| `preserver copy --remove ID` | remove a rule or cancel a copy job |

`--sets` also takes `personal/github` and `personal/local/FOLDER`. The locked key goes with any personal part. Excluding something deletes nothing from the target.

**Verify**

| command | what it does |
|---|---|
| `preserver verify [--foreground]` | read the archive back and compare checksums |
| `preserver verify --list` | findings so far and when each part was last checked |
| `preserver verify --repair [--foreground]` | mend findings from another version, a copy or upstream |
| `preserver verify --accept PATH` | settle a finding you caused by changing or removing files |

**Queue**

| command | what it does |
|---|---|
| `preserver queue list [--watch]` | jobs and their progress |
| `preserver queue show ID` | one job and its log |
| `preserver queue log ID` | complete log of a job's last run |
| `preserver queue pause ID`, `pause --all` | pause one job or all |
| `preserver queue resume ID`, `resume --all`, `resume --drive DRIVE_ID` | resume one job, all, or a drive's |
| `preserver queue cancel ID` | cancel a job |
| `preserver queue retry ID` | retry a job |
| `preserver queue prio ID PRIORITY` | change a job's priority |
| `preserver queue run` | mount the primary drive and run the queue here |

**Desktop and services**

| command | what it does |
|---|---|
| `preserver drives` | primary, registered and removable drives |
| `preserver open` | mount the backup drive and open the archive |
| `preserver tray` | run the tray icon |
| `preserver daemon` | run the queue, schedules and copy rules |
| `preserver install [--uninstall]` | Windows: register or remove the logon tasks |
| `preserver-gui` | window: status, actions, settings, drives, public sets, ISOs |

**Everywhere:** `-h`, `--help`; `preserver -V`, `--version`.

</details>

<details>
<summary><b>Config</b>: <code>config.toml</code></summary>

Start from [`docs/config.example.toml`](docs/config.example.toml).

| key | what it does |
|---|---|
| `owners` | GitHub users or orgs to back up (required) |
| `primary_uuid` | backup drive's filesystem id (required) |
| `repos` | extra `owner/name` repositories |
| `models` | Hugging Face models: `{ repo, assets }`, assets default `*.gguf` |
| `transport` | `ssh` (default) or `https` |
| `bandwidth_mbit` | public download cap, default 80, 0 for none |
| `bandwidth_windows` | timed overrides: `from`, `to`, `mbit`, optional `days` |
| `reserve_percent` | drive space kept free, 0 to 90, default 10 |
| `[[local]]` `name`, `path` | a folder to back up; `path` is absolute |
| `[[local]]` `origin` | reserved, nothing reads it yet |
| `[schedule]` `personal`, `local`, `public` | `"H:MM:SS"` interval, `"HH:MM"` daily, `"sun 12:30"` weekly |
| `[verify]` `every` | weekly by default; a schedule or `"off"` |

Other files in `~/.config/preserver/`:

| file | what it holds |
|---|---|
| `copy.toml` | copy rules, written by `preserver copy` |
| `drives.d/<id>.toml` | extra drives: `role`, `label` |
| `hf-token` | Hugging Face token, only for gated models |

</details>

## Stack

Rust, with age, gix, ureq, rustls, pgp, minisign-verify, eframe, ksni and zbus.

## Ops

- **config, keys:** `~/.config/preserver/`; keys in `personal/`, copied to the drive
- **state, cache:** `~/.local/state/preserver/` (job logs in `logs/`), `~/.cache/preserver/`
- **drive:** `preserver/`: `github-repos-personal/`, `local-personal/`, `public/` (unencrypted), `kit/`, `INDEX.html`
- **service:** `preserver-daemon`, `preserver-tray` user units; `journalctl --user -u preserver-daemon`
- **upgrade, uninstall:** `git pull && ./install.sh`, undo with `--rollback`; `--uninstall` keeps config, keys and backups

## Issues

[Open one](https://github.com/SevensRequiem/preserver/issues/new/choose) for a `bug`, an `enhancement`, a `performance` problem or a `question`.
