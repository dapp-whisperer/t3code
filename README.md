# T4 Code

[Download T4 Code for desktop](https://github.com/dapp-whisperer/t3code/releases/latest)

T4 Code is an unofficial fork of [T3 Code](https://github.com/pingdotgg/t3code). It is not affiliated with, endorsed by or maintained by T3 Tools, Inc. Check the release notes for signing status and checksums.

## Custom features in this fork

The `fork` branch of [dapp-whisperer/t3code](https://github.com/dapp-whisperer/t3code) tracks [upstream main](https://github.com/pingdotgg/t3code/tree/main). The installation instructions below refer to upstream builds. Use the desktop release above for these changes.

- **Opt-in telemetry.** Product analytics and relay tracing default to off. Choose Minimal or Full in **Settings → General → Privacy & telemetry**, or set `T3CODE_TELEMETRY_ENABLED=true` to opt in on a host. `DO_NOT_TRACK=1` and managed policy can still disable them.
- **Shared wallpaper.** Place a local JPEG at `apps/web/public/wallpaper.jpg` before building. The image stays out of Git. In **Settings → Appearance**, toggle the wallpaper or adjust its brightness and tint strength. The sidebar adds shading for readability, and the terminal shows the same image behind uncolored cells.
- **Pi model picker.** Set `e2eeOnly` to `true` in the Pi provider configuration to filter discovered models by the `e2ee-` prefix. The picker prefers Venice’s `e2ee-deepseek-v4-1-flash-1017-abliterated` when available. If no models match, Pi’s default stays available. This filter does not verify encryption.
- **No GitHub star prompt.** Sending chat messages never triggers a request to star the repository.
- **Linux builds.** AppImage builds skip the extra Debian package. To reuse a prebuilt browser secret helper, set `T3CODE_DESKTOP_REUSE_BROWSER_SECRET=true` and point `T3CODE_DESKTOP_BROWSER_SECRET_BINARY` at the executable.

## Upstream project information

T3 Code runs the coding agents on your machine and gives them one fast interface. Start a thread at your desk, then approve the next step from your phone.

Use your existing agent subscription or API key. T3 Code is free and open source.

## Install upstream T3 Code

### Desktop app

[Download T3 Code](https://t3.codes/download) for macOS, Windows, or Linux. See [package managers, WSL and AppImage](./docs/user/install.md#desktop-app).

### Command line

This installs the `t3` command. Run `t3` to start the server and open the web app.

```bash
curl -fsSL https://t3.codes/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://t3.codes/install.ps1 | iex
```

To try it once without an install, run `npx t3@latest`.

### Phone

Get the app from the [App Store](https://apps.apple.com/us/app/t3-code-remote-claude-more/id6787819824) or [Google Play](https://play.google.com/store/apps/details?id=com.t3tools.t3code). Then follow [remote access](./docs/user/remote-access.md) to connect it to your computer.

### Sign in to an agent

On the machine with your code, choose **Set up** on the Welcome page or open [Settings → Providers](./docs/user/install.md#providers). Sign in to one agent, open a folder and start a [new thread](./docs/user/thread-sidebar.md).

## Documentation

[All user guides](./docs/user/README.md#documentation-index) · [Permissions](./docs/user/permission-modes.md) · [Source control](./docs/user/source-control.md) · [Outside agents](./docs/user/outside-agents.md) · [FAQ](./docs/user/faq.md) · [Contributor docs](./docs/README.md#working-on-t3-code)

## Contributing

We have limited review capacity. Small, focused fixes are the most likely to be merged. Features need an approved discussion first.

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) before you report a bug or open a pull request.
- Put feature requests in [Ideas](https://github.com/pingdotgg/t3code/discussions/categories/ideas).
- Build from source with the [development runbook](./docs/operations/00_development.md#first-checkout). The [architecture overview](./docs/internals/01_architecture.md) explains how it works.
- Get help in [Discord](https://discord.gg/jn4EGJjrvv).

## License

The source code in this repository is licensed under the [MIT License](./LICENSE).

## Trademarks and forks

The MIT license applies **only to the source code**. It does not grant any rights to T3 Tools, Inc.'s trademarks, branding, or trade dress, including the **T3 Code** name, wordmark, logos, and application icons.

If you fork, redistribute, or build on T3 Code's source code:

- **Use your own branding.** Replace the T3 Code name, wordmark, logos, and application icons in any public fork, redistributed build, website, package, or app store listing.
- **Be explicitly clear that your project is unofficial.** Do not use the T3 Code name, wordmark, logo, or branding in your own projects without making it unmistakably clear that your project is unofficial and not affiliated with or endorsed by T3 Tools, Inc.

Using our name, wordmark, logo, or branding in a way that suggests official status or affiliation is trademark infringement and unlawful. **Any project indicating or implying that it is an official version of T3 Code when it is not will be pursued to the full extent of the law.**

See [TRADEMARK.md](./TRADEMARK.md) for the full trademark and branding policy.
