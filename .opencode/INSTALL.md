# Revayat Scientific in OpenCode

Download and verify the signed archive for your operating system and
processor. The archive contains one executable, `bin/revayat-scientific`
on Linux or `bin/revayat-scientific.exe` on Windows. Keep the skill and
its resources in the extracted tree and run the installer with the
path of your OpenCode project.

```sh
./bin/revayat-scientific install --agent opencode --scope project --path "/path/to/project"
```

On Windows, use `./bin/revayat-scientific.exe` in PowerShell. This
installs the skill, references and executable under
`.opencode/skills/revayat-scientific/`. Open the project in OpenCode
and confirm that exactly one `revayat-scientific` entry appears in the
native skill list.

Keep one installation per project. To update, verify the signed archive
and extract it into a fresh folder. Check `--version` and run the same
command with `--force`. The installer
keeps the previous recognized installation in its backup directory.
To remove the skill, close the session and remove only the installed
`revayat-scientific` directory after preserving any local edits.
