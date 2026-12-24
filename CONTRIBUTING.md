# Contributing

Thank you for looking. The project is young, so a report from a real installation is worth as much as code.

## Ask or report

Open an [issue](https://github.com/Nikolay1994Kaz/evidencestore/issues). Say which version you run (`esgate -version`, `evidencestore version`), what you did, what you expected and what you saw. Take keys, tokens and private text out of the logs first.

**A vulnerability is not an issue.** Report it privately: [SECURITY.md](SECURITY.md).

## Propose a change

1. **For more than a small fix, open an issue first.** Some things are left out on purpose. [The decisions](docs/dev/DECISIONS.md) (in Russian) say which, and why.
2. **Build and test**: [Development](docs/development.md). Go 1.26.12 or newer is all you need for most of it.

   ```sh
   go build ./... && go vet ./... && go test -race ./...
   ```

3. **Bring a test** that fails without your change.
4. **Change the documentation with the code.** `python3 scripts/docs-check.py` finds broken links and flags that no page names.
5. Open a pull request to `master`. CI runs the tests on Linux, Windows and macOS, the installers on clean machines, and Docker.

## Good places to start

- **A description of a system**: Zendesk, Pipedrive, GitLab, your own service. It is one JSON file and no Go: [Describe a system of your own](docs/http-description.md).
- **A check on a live system** that was tried only on a stand-in: amoCRM, Bitrix24, МойСклад, Kaspi, Ozon, Yandex Tracker. Tell what did not fit.
- **A distribution** the installers were not tried on: Debian, RHEL, Fedora.

## Languages

The documentation and everything the programs print are in English. Comments in the code, commit messages and the notes in `docs/dev/` are in Russian. A pull request in English is welcome.

By sending a change you agree that it is under the project's licence, [Apache 2.0](LICENSE).
