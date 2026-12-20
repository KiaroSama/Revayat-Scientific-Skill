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
`references/pdf-output.md` next to the skill. Select the matching signed
native executable from the release archive and keep the platform
companion beside it. Supply the full executable path to the skill.

To remove the package, use `pi remove --local` with the same source you
installed. To switch versions, register the updated verified source and
select the corresponding signed binary.
