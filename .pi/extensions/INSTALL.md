# Revayat Scientific in Pi

The root `package.json` exposes the skill through `pi.skills`. Install
from the repository or register a checked-out package. Run either
command from the intended project to keep the registration local.

```sh
pi install --local git:github.com/KiaroSama/Revayat-Scientific-Skill
pi list
```

For a checkout, substitute the absolute path of the directory containing
`package.json` for the Git source. In a new Pi session, run
`/skill:revayat-scientific` and check that it can read
`references/pdf-output.md` next to the skill. Verify the signed archive
for your system and architecture. It contains one executable,
`bin/revayat-scientific` on Linux or `bin/revayat-scientific.exe` on Windows.
Keep the skill and its resources in the extracted tree and supply the
full executable path to the skill.

To remove the package, use `pi remove --local` with the same source you
installed. To switch versions, register the updated verified source,
extract the corresponding signed archive into a fresh folder and check
the executable's `--version`.
