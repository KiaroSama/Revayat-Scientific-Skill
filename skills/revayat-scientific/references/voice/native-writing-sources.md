# Native writing guidance provenance

Four MIT-licensed skills are intentionally vendored as standalone native project-plugin skills. Every selected upstream file is retained byte-for-byte at the pinned commit, except one nonsemantic trailing-space removal at line 356 of Persian Writing `references/translation.md` to satisfy the repository whitespace check; the original SKILL.md becomes UPSTREAM-SKILL.md. The concise local SKILL.md entry point directs agents to that complete guide and the local reference closure. The fallback under this directory is byte-identical except for the discoverable entry filename, changed to GUIDE.md. The fallback is for the single-skill signed archive and native installer, not additional plugin discovery.

| Skill | Pinned upstream commit | Retained upstream files |
| --- | --- | ---: |
| persian | [`d7bab9cb741baa74e50c1aaba66d25b5c4280f79`](https://github.com/Mojtaba-Alehosseini/persian-skill/tree/d7bab9cb741baa74e50c1aaba66d25b5c4280f79) | 15 |
| persian-writing | [`960d70a3cb3eff2a16f26bcdcc835bdcd2ea3c9f`](https://github.com/ali2000hos/persian-writing/tree/960d70a3cb3eff2a16f26bcdcc835bdcd2ea3c9f) | 32 |
| avoid-ai-writing | [`48cd2aa4a556f3d28b497bc25f3b7a5579e7abe4`](https://github.com/conorbronsdon/avoid-ai-writing/tree/48cd2aa4a556f3d28b497bc25f3b7a5579e7abe4) | 8 |
| ux-writing | [`36b162c1db8272ccd529eab8fb6636c07c2740ba`](https://github.com/batuhankarasakal/Skills/tree/36b162c1db8272ccd529eab8fb6636c07c2740ba) | 4 |

Retain each LICENSE and the Persian NOTICE, Persian Writing THIRD_PARTY_NOTICES.md and Avoid AI Writing NOTICE.md. The UX Writing source's repository MIT license is retained beside its guide. The static glossary/idiom seeds in the two Persian skills are only lookup aids; their upstream notices identify authorship and external sources not ingested into these banks. Scientific terminology approval remains mandatory. Font binaries, executable helper scripts, third-party dictionaries, evals, tests and unrelated upstream plugin assets are excluded; references that mention these are interpreted using the scientific skill's own native checks and fonts. No script, service, runtime installation, external plugin, or download is needed to read and apply these guides.

## Exact source file inventory

Git blob IDs below identify source bytes, not an assertion of linguistic quality. The single normalized Persian Writing file derives from upstream blob `14b56298e0585454402d792dd6615db7bccc92ee` and is distributed as blob `25edec2339ecb0e107b542d64fbe2067947beef1` in both locations. Each listed relative destination appears under both the native skill and its archive fallback.

| Skill | Upstream source | Relative destination | Git blob |
| --- | --- | --- | --- |
| persian | `LICENSE` | `LICENSE` | `d0b20fea9cb1f0dfbb2a8c0e2d5bdbbf9fc03221` |
| persian | `NOTICE` | `NOTICE` | `74847881f2e869d6139cfbe80b39390033323ec1` |
| persian | `skills/persian/SKILL.md` | `UPSTREAM-SKILL.md` | `125dad5404bb687f093a4573e40c3941e96392f4` |
| persian | `skills/persian/references/ai-tells.md` | `references/ai-tells.md` | `5589f8f759bfeedfcf42328aa6533d1a06d3ecf7` |
| persian | `skills/persian/references/fa-to-en.md` | `references/fa-to-en.md` | `2d93da40ac3357340ea3d00ef71fe024d32a4c6e` |
| persian | `skills/persian/references/files.md` | `references/files.md` | `51554970b373501d1fbb43d7e7d33d1421b8a092` |
| persian | `skills/persian/references/lexicon.md` | `references/lexicon.md` | `7a698c8aac4b5163c5347bb34c20d64c5461667c` |
| persian | `skills/persian/references/localization.md` | `references/localization.md` | `3c2e5fc1e96e34d80b4329dde13d50e1a2cd1733` |
| persian | `skills/persian/references/persian-answers.md` | `references/persian-answers.md` | `39d26be40ffee26669a50f7399b835bc5de32530` |
| persian | `skills/persian/references/pitfalls.md` | `references/pitfalls.md` | `526fc8e58940147b55b319ff64604cfd97596554` |
| persian | `skills/persian/references/register-guide.md` | `references/register-guide.md` | `e79cc6168d53e03b4bd3ea82cafb30c6a77e7107` |
| persian | `skills/persian/references/review-lenses.md` | `references/review-lenses.md` | `e308065c6faa7d9a215eaa62b0adbab5effd0c3b` |
| persian | `skills/persian/references/typography-and-rtl.md` | `references/typography-and-rtl.md` | `eca1af00e56b1ba5eb997bb6c4effe23704a92a7` |
| persian | `skills/persian/scripts/data/glossary.tsv` | `scripts/data/glossary.tsv` | `26f0e7b6af439856b6d97cabbe8bad1c11fcbe4b` |
| persian | `skills/persian/scripts/data/idioms.tsv` | `scripts/data/idioms.tsv` | `b1185c1eb9d8275817cfe2f24083351d1733ec11` |
| persian-writing | `LICENSE` | `LICENSE` | `9404273b4567eb3761d4e25f2e78fdef86eb3cd2` |
| persian-writing | `SKILL.md` | `UPSTREAM-SKILL.md` | `c53a582c627689d9dbfb06b30aacd2fade76790c` |
| persian-writing | `THIRD_PARTY_NOTICES.md` | `THIRD_PARTY_NOTICES.md` | `d1091ccc106928c121fab9471ba49b61aefa9533` |
| persian-writing | `assets/rtl-output-rule.md` | `assets/rtl-output-rule.md` | `873594972027ed9af473c3983da6f2dd712fd27a` |
| persian-writing | `references/academic.md` | `references/academic.md` | `1053f54d67838930ccb94ecfbdd81e41c9fd7a3e` |
| persian-writing | `references/chat-answers.md` | `references/chat-answers.md` | `b0e4bc6772d4aed91ec610fcea88a59fdf372f4e` |
| persian-writing | `references/cleanup/davat-api.md` | `references/cleanup/davat-api.md` | `5429c02150818ca444f4d8fb4710c3fb5e549451` |
| persian-writing | `references/cleanup/paknevis-rules.md` | `references/cleanup/paknevis-rules.md` | `991d8e1bdaf55120f11ba153103dac462688bd1b` |
| persian-writing | `references/cleanup/usage-patterns.md` | `references/cleanup/usage-patterns.md` | `f6ec6bc3bb2e2f77a20b7cba5153d12eb21d1903` |
| persian-writing | `references/content-structures.md` | `references/content-structures.md` | `9172bc946fc6d015083a0c890b30a8fa16b4be16` |
| persian-writing | `references/docx-pdf.md` | `references/docx-pdf.md` | `f170b9e5191790b445eda5610d69796080036e06` |
| persian-writing | `references/fonts.md` | `references/fonts.md` | `e84a41cf213adcd3a22dc0cf27d689494f5cefca` |
| persian-writing | `references/format-skills-fa.md` | `references/format-skills-fa.md` | `47b93248f219d9c9189c5b601e6c80ce7d64741d` |
| persian-writing | `references/html-css.md` | `references/html-css.md` | `b9b16c02b1609e06cc94c5f37f1b874748b9c624` |
| persian-writing | `references/imla-academy.md` | `references/imla-academy.md` | `3f9b02340b0217062b250ef32ebdc04747012da6` |
| persian-writing | `references/iran-forms.md` | `references/iran-forms.md` | `64c6e3a27ab04c67263cc2fa80b519367b87cbc4` |
| persian-writing | `references/lexicon.md` | `references/lexicon.md` | `d1c260e3c710ff78e4e70b94a5a3c36c26642274` |
| persian-writing | `references/locale.md` | `references/locale.md` | `1e8dc13b299fa305bc2daa066f14904658220cf8` |
| persian-writing | `references/localization.md` | `references/localization.md` | `80e5db7d3a03f21881df599e5f2e53cd873926f3` |
| persian-writing | `references/market-copy.md` | `references/market-copy.md` | `e3740b59534fab500a906b17f37a9bac58842f86` |
| persian-writing | `references/neutral-documentation.md` | `references/neutral-documentation.md` | `160463705e11b8000480c34f3391bab640f60411` |
| persian-writing | `references/orthography.md` | `references/orthography.md` | `0d6cce9ea5734c79ba074c601fd9498a75eaf93f` |
| persian-writing | `references/pptx.md` | `references/pptx.md` | `5c40f076cdbf0c9dced8c74e14bdab85005a4a36` |
| persian-writing | `references/reports.md` | `references/reports.md` | `fa3de32ca5629f84bd0628e29363a456d7e7ce4e` |
| persian-writing | `references/seo-copywriting.md` | `references/seo-copywriting.md` | `9b98661bb422fb882f0b613fa59f2a1b61736673` |
| persian-writing | `references/social-channels.md` | `references/social-channels.md` | `e68fc86173813aeab8957e1aec1a6f74e665c3b6` |
| persian-writing | `references/styles.md` | `references/styles.md` | `bdfa591383ed5ac1a118928a2e48a748846429fd` |
| persian-writing | `references/translation-fa-en.md` | `references/translation-fa-en.md` | `100c90121ebf86f333bc87d8818014259cf33f6e` |
| persian-writing | `references/translation.md` | `references/translation.md` | `14b56298e0585454402d792dd6615db7bccc92ee` |
| persian-writing | `references/writing-style.md` | `references/writing-style.md` | `b683acb3b3eda6bbb57bce8e0d40ff4655c0579a` |
| persian-writing | `scripts/data/glossary.tsv` | `scripts/data/glossary.tsv` | `d804b4aacf512880275fc2c806dfdf206cc654a4` |
| persian-writing | `scripts/data/idioms.tsv` | `scripts/data/idioms.tsv` | `143b9522b21063abe636ec612a459bf00d221861` |
| avoid-ai-writing | `LICENSE` | `LICENSE` | `2fbcd55c452a545d8fe75efeb3bae0c6ab01d1cc` |
| avoid-ai-writing | `NOTICE.md` | `NOTICE.md` | `68df23e2cffbe723a9b3c5d6be7e4bf650cd3031` |
| avoid-ai-writing | `SKILL.md` | `UPSTREAM-SKILL.md` | `66f79215976d45d154523715a1b5a1f9dd3d2b81` |
| avoid-ai-writing | `detector/CATEGORIES.md` | `detector/CATEGORIES.md` | `ed61bf74a5fe92c7e924e4337d76d297d3f57aa5` |
| avoid-ai-writing | `examples/README.md` | `examples/README.md` | `7754f28a7f85381dbd6bcf06b298d70880492a96` |
| avoid-ai-writing | `examples/prose.json` | `examples/prose.json` | `b8b95a881698f7fcffb3f57cfb94df2bb7dcdff7` |
| avoid-ai-writing | `examples/technical.json` | `examples/technical.json` | `7043041c9ba96214f7e1b97c04922d3a33ef1a87` |
| avoid-ai-writing | `references/patterns.md` | `references/patterns.md` | `b15528b026569f1096535c70eca0f31acbc52f0d` |
| ux-writing | `LICENSE` | `LICENSE` | `dd8b2d9a922bedef52b8d20cc33714f9281358a0` |
| ux-writing | `skills/ux-writing/SKILL.md` | `UPSTREAM-SKILL.md` | `70c0e0685fc49a0a321e645949b34cb53fcd10e4` |
| ux-writing | `skills/ux-writing/agents/openai.yaml` | `agents/openai.yaml` | `149871a7f01f07dbb333e752fdba38c2558d8561` |
| ux-writing | `skills/ux-writing/examples/ux-writing.json` | `examples/ux-writing.json` | `94921d1a5b71cc5882cf7ccde1a6fc8e95f5c6c3` |
