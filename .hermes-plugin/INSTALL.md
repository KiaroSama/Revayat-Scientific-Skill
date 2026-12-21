# Revayat Scientific in Hermes Agent

Hermes Agent reads the repository's root `plugin.json` and discovers
`skills/revayat-scientific/SKILL.md`. The package supplies one skill with
its references and assets. It registers no tools, hooks, or servers.

Install into the chosen Hermes profile and review the source before enabling.

```sh
hermes plugins install KiaroSama/Revayat-Scientific-Skill --no-enable
hermes plugins list
hermes plugins enable revayat-scientific
```

In a new session, run `skills_list` and open
`revayat-scientific:revayat-scientific` with `skill_view`. Confirm it can
read `references/pdf-output.md` relative to the skill. Verify the signed
archive for your system and architecture. It contains one executable,
`bin/revayat-scientific` on Linux or `bin/revayat-scientific.exe` on Windows.
Keep the skill and its resources in the extracted tree and supply the
executable's full path when starting the translation. For a standalone
upgrade, extract the verified archive into a fresh folder, check
`--version` and run the installer with `--force`.

For a project-local standalone install, extract the signed native
archive and run `revayat-scientific install --agent hermes --scope project
--path /path/to/project` from the extracted package. Expect discovery
under `.hermes/skills/revayat-scientific/` and use only one route.

For a managed plugin, run `hermes plugins update revayat-scientific` to
update it or `hermes plugins disable revayat-scientific` followed by
`hermes plugins remove revayat-scientific` to remove it. Verify discovery
in a new session. For standalone use, remove only the installed skill
directory after preserving any local edits.
