# Revayat Scientific in OpenCode

Download and verify the signed archive for your operating system and
processor. Extract it and keep both executables together in its `bin/`
directory. From the extracted skill, run the installer with the path
of your OpenCode project.

```sh
./bin/revayat-scientific install --agent opencode --scope project --path "/path/to/project"
```

On Windows, use `./bin/revayat-scientific.exe` in PowerShell. This
installs the skill, references and native executables under
`.opencode/skills/revayat-scientific/`. Open the project in OpenCode
and confirm that exactly one `revayat-scientific` entry appears in the
native skill list.

Keep one installation per project. To update, verify and extract the new
signed release and run the same command with `--force`. The installer
keeps the previous recognized installation in its backup directory.
To remove the skill, close the session and remove only the installed
`revayat-scientific` directory after preserving any local edits.
