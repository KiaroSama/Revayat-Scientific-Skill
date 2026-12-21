# Research evidence and adoption boundaries

## Upstream delta review — 2026-11-13 (UTC)

The [current inventory](upstream-revisions.json) contains 35 repository identities.
The November 13 refresh covers the original 33 HEADs, with exact UTC observation
bounds per batch; two voice-guidance repositories were added at pinned HEADs
checked November 16. [Voice provenance](voice/README.md) records the three bundled
MIT guidance sets and their retained paths. The
[November 13 selected-source record](upstream-review-2026-11-13.md) names actual
immutable documents and diffs read for the five changed repositories; the other
28 retain their November 10 selected-source review. Four deltas inform guidance:
revision-aware recovery and corrupt bookkeeping in [long documents](long-documents.md),
link/story/nesting/math/code and image preservation in [extraction](extraction.md),
and retained cleanup authority plus narrowly scoped readiness in [review](review.md).
PDFMathTranslate's changes are generated star-history assets only.

These are review methods and preservation criteria. They do not establish the
same implementation defects in Revayat, add automatic sync or provider discovery,
or import external runtimes, models or test data. The dated source record also
separates new Rust/dependency release observations from actual implementation
and native verification. The historical review below and the
[November 10 record](upstream-review-2026-11-10.md) remain available.

## Rust migration review — 2026-11-10 (UTC)

[Upstream revisions](upstream-revisions.json) now records 35 repository identities;
the observations in this historical review cover the original 33. The two later
voice-guidance additions retain their own November 16 observation bounds. The
inventory is discovery evidence, not a claim that every repository's complete
history was reviewed. The following documents were read for this review. A separate
[selected-source review](upstream-review-2026-11-10.md) records actual documents
read for the other 23 repositories, completing selected-document inspection
across all 33 identities. It records decisions and limitations rather than
claiming a full history, dataset or translation-quality audit:

| Inspected source | Finding adopted or retained |
| --- | --- |
| [QuantEcon glossary](https://github.com/QuantEcon/action-translation/blob/80d4ae6a8eececa5395067dc1647b4f9594c52ef/docs/user/glossary.md) and [changelog](https://github.com/QuantEcon/action-translation/blob/80d4ae6a8eececa5395067dc1647b4f9594c52ef/CHANGELOG.md) | A loaded glossary can still be omitted from actual translation requests when language labels replace language codes. Review applicable rows in the actual drafting context. New whole-document fixes preserve front matter and detect damaged fences; these inform the explicit Markdown/MyST review in [long documents](long-documents.md), not an unsupported CLI parser claim. |
| [K-Dense scientific writing](https://github.com/K-Dense-AI/scientific-agent-skills/blob/2d2065fb4520fa3f3f2bcf61cff26ec8b7eba4b5/skills/scientific-writing/SKILL.md) and [peer review](https://github.com/K-Dense-AI/scientific-agent-skills/blob/2d2065fb4520fa3f3f2bcf61cff26ec8b7eba4b5/skills/peer-review/SKILL.md) | Preserve claim/evidence provenance and distinguish reporting completeness from scientific validity. Their local Python tools and venue-submission workflow remain external; no additional interpreter is added to Revayat. |
| [Persian skill](https://github.com/Mojtaba-Alehosseini/persian-skill/blob/4264f6ef03f7568bc15b14287a3db09bc815fc31/README.md), [paper engineering](https://github.com/Hongyuan-Lu/academic-paper-engineering/blob/84ac7bc820afa094b567de5a6e04fa000a0d232e/README.md), [PARME](https://github.com/DOLMA-NLP/PARME/blob/6df9269acc75377ed6be3bf2f7966c8e238a62bd/readme.md) and [translation-agent](https://github.com/andrewyng/translation-agent/blob/e0fc605acbb5d78cb7a58a98bc8bd8f0056df49c/README.md) | Current README content retains the earlier scope distinctions: literary style examples do not authorize changing scientific meaning; paper engineering has an intermediate representation; PARME's Zazaki alignment differs; reflection metrics are not proof of document fidelity. No copied banks, corpora or runtime code. |
| [Hazm](https://github.com/roshan-research/hazm/blob/a399c8293c5165544aaef76ead78bda9f4275888/README.md) and [DadmaTools](https://github.com/Dadmatech/DadmaTools/blob/8e779244b980672be90f032c1e7a3a5360aa77c4/README.md) | Normalization and full cleaning can change source characters, numbers and links. Keep them outside the native runtime and preserve quoted/technical spans. |
| [BabelDOC](https://github.com/funstory-ai/BabelDOC/blob/dd9adc352b957533d05b8cb94e88a7589cc56a35/README.md) and [PDFMathTranslate-next](https://github.com/PDFMathTranslate/PDFMathTranslate-next/blob/07022b4d8585330c6b8413dd2cea9d203d1efb36/README.md) | Independent PDF translation products retain their own installation, language and licensing constraints. No runtime is vendored or represented as Rust migration work. Actual Persian shaping and layout still require the selected renderer's checks. |

Verified tool releases: [cargo-audit 0.23.0](https://github.com/rustsec/rustsec/releases/tag/cargo-audit%2Fv0.23.0)
(updated pin), [zizmor 1.32.0](https://github.com/zizmorcore/zizmor/releases/tag/v1.32.0),
[actionlint 1.7.12](https://github.com/rhysd/actionlint/releases/tag/v1.7.12),
[Windows Poppler 26.09.0-0](https://github.com/oschwartz10612/poppler-windows/releases/tag/v26.09.0-0)
and [Vazirmatn 33.003](https://github.com/rastikerdar/vazirmatn/releases/tag/v33.003).
The last four already match this branch's pins. The CodeQL 4.39.3 update
from dependency PR #32 is already present in the Rust reference branch.

The 2.7 update moved the workflow scanner to [zizmor 1.33.1](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1). The 1.33 series adds a Git checkout audit, and 1.33.1 fixes an audit failure on service expressions.

## Further skill review — 2026-09-24

The following public repositories were inspected for reusable procedures. Since
the November 16 voice-guidance integration, selected Persian, humanizer and Russian
Markdown craft references are bundled verbatim at pinned commits; the [provenance
and precedence rule](voice/README.md#precedence) defines their scope. Their scripts,
banks, corpora, models and templates are not imported. The bundled native
`term-brief` and source-evidence guidance remain independently written for this
project's existing ledger and any original source language.

| Primary source | Useful method | Boundary and decision |
| --- | --- | --- |
| [Persian skill](https://github.com/Mojtaba-Alehosseini/persian-skill) | Review Persian register, machine-translation pitfalls and AI tells separately from source fidelity; select only glossary entries present in the source. | MIT; vendored Markdown craft guidance at pinned commit `4264f6ef03f7568bc15b14287a3db09bc815fc31`, with LICENSE and NOTICE. Banks, scripts and automatic digit normalization are still not imported; native `term-brief` owns source-filtered lookup. Follow [voice precedence](voice/README.md#precedence). |
| [Humanizer](https://github.com/blader/humanizer) | Recognize stock AI phrasing and improve flow without changing supported facts. | MIT; SKILL.md and LICENSE vendored at `b48c832f0f809c1b5658edbb838c2521b72f2413`. Persian fluency and English replies use its patterns under [voice precedence](voice/README.md#precedence); scientific hedges and claims remain intact. |
| [Great Russian](https://github.com/frolin/great-russian-skill) | Recognize officialese and machine tics in Russian register; write natural Russian replies. | MIT; SKILL.md, seven Markdown references and LICENSE vendored at `c9ba8661768927c21b7ba5608e63dce832c568b5`. Use for source-register reading and Russian writing, never a rewritten Russian translation intermediary; follow [voice precedence](voice/README.md#precedence). |
| [Scientific writing](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/skills/scientific-writing/SKILL.md), [library paper](https://arxiv.org/abs/2609.00065) | Locate claims and numbers in the original, distinguish verified evidence from search leads and missing details, and check confidentiality. | MIT skill; its manuscript drafting and optional Python 3.11 tools are outside this translation package (minimum Python 3.11 since 2026-10-08). Adapt source-bound review guidance, not scripts or a claim of human verification. |
| [Academic paper engineering](https://github.com/Hongyuan-Lu/academic-paper-engineering) | Maintain section-specific translation/style memory and never silently change scientific numbers, formulas or references. | MIT repository; published translation direction is Chinese→English, not Chinese→Persian. Adopt section-role checks for any source language; do not bundle its publisher templates or pdflatex workflow. |
| [PARME](https://github.com/DOLMA-NLP/PARME), [license](https://github.com/DOLMA-NLP/PARME/blob/main/LICENSE) | English–Persian–regional-language alignment covers seven named low-resource languages; the Zazaki material instead pairs with English/Kurmanji. | MIT repository, general-domain sentences. Verify the exact variety, direction, corpus provenance and reuse terms for each job; no sentence is bundled or treated as reviewed Persian scientific gold. |

Kassis, T., Agarwal, V., He, Y., Patel, D., and Brueckner, A. M. (2026).
*Scientific Agent Skills: A Library of Procedural Knowledge for Research Agents*.
arXiv:2609.00065. [DOI](https://doi.org/10.48550/arXiv.2609.00065).

Initial review: 2026-09-14. The added skill review above is dated 2026-09-24.
These primary sources informed the skill's translation,
review and document-preservation rules. Lessons below are independently written;
no external model, library implementation, corpus or evaluation examples were
imported by this research. Repository and dataset licenses are separate checks.

A resource covering a language pair does not establish this skill's accuracy for
that pair, discipline or document format. Published scores belong to the systems
and evaluation sets in their papers. A reported issue is evidence to investigate,
not a reproduced defect in every version or renderer.

## Citation-review methods — 2026-10-02

The independently written [citation crosswalk](review.md#citation-evidence-crosswalk)
separates source preservation, key matching, verified metadata and read claim support.
Inspected MIT references: K-Dense's [peer review](https://github.com/K-Dense-AI/scientific-agent-skills/blob/ed4cea6cb24b0588f144264125e255ce8ce43f66/skills/peer-review/SKILL.md)
and [citation management](https://github.com/K-Dense-AI/scientific-agent-skills/blob/ed4cea6cb24b0588f144264125e255ce8ce43f66/skills/citation-management/SKILL.md).
Only bounded evidence distinctions are adopted; the peer-review Python 3.11+
tools, citation network clients, editorial decisions and bibliography rewriting
are not bundled.
Proprietary document skills were not copied or used to derive this implementation.

The shared TeX scanner remains a bounded literal/comment analysis, not a full
engine or macro expander. Stable [pylatexenc](https://github.com/phfaist/pylatexenc)
was assessed rather than added: broader syntax needs equivalent offsets,
include attribution and native compiler controls before replacing this subset.
Batch DOCX acceptance uses deterministic traversal/byte-preservation assertions,
not a cross-machine timing promise. Existing CI logs and artifacts provide evidence;
no generic evidence service or manuscript upload was added.

## Persian scientific prose and terminology

| Source | Verified lesson | Scope or license caveat | Adoption in this skill |
| --- | --- | --- | --- |
| [Persian writing: academic register](https://github.com/ali2000hos/persian-writing/blob/main/references/academic.md), [register selection](https://github.com/ali2000hos/persian-writing/blob/main/references/writing-style.md) | Academic register permits measured passive constructions and familiar Persian technical terms. Select register from the deliverable, not the conversational request. | [MIT](https://github.com/ali2000hos/persian-writing/blob/main/LICENSE); authoring guidance is not a translation contract. Its [evaluation prompts](https://github.com/ali2000hos/persian-writing/blob/main/evals/evals.json) do not establish bilingual scientific accuracy. | Judge scholarly verbs in context; preserve claims and source structure. Do not import blanket word bans, invented examples, bibliography reordering or automatic numeral conversion. |
| [QuantEcon Persian glossary](https://github.com/QuantEcon/action-translation/blob/main/glossary/fa.json), [glossary contract](https://github.com/QuantEcon/action-translation/blob/main/docs/user/glossary.md) | Scientific equivalents need discipline context; drafting and review must use the same selected glossary. An unreadable explicit glossary must not silently fall back. | [MIT](https://github.com/QuantEcon/action-translation/blob/main/LICENSE); individual entries are candidates, not universal terminology rulings. | Carry the selected `terms.tsv` revision through drafting, correction and resumption; prefer established Persian concepts in journal prose. |
| [Persian ML glossary: bias discussion](https://github.com/erfannoury/persian-ml-glossary/issues/2) | Selection bias, estimator bias and neural-network bias cannot be resolved by a context-free word replacement. | [MIT](https://github.com/erfannoury/persian-ml-glossary/blob/master/LICENSE); discussion contains proposals and disagreement. | Record separate concept/sense decisions; mark uncertain equivalents and retain a lookup designation where useful. |
| [Persian algorithm article](https://github.com/2077DevWave/cp-algorithms-fa/blob/main/src/num_methods/binary_search.md) | The article marks its AI-generated translation status and keeps mathematical notation distinct from Persian explanation. | [CC BY-SA 4.0](https://github.com/2077DevWave/cp-algorithms-fa/blob/main/LICENSE); this AI-tagged article is not a reviewed gold reference. | Report which sections were drafted and which actually received source-based review; retain figure-specific provenance. |
| [Kaman academic translator source](https://github.com/Mohammad-Hasan-Kaman/kaman-ai-translator/blob/main/translator_app_v2.py) | Page text extraction and image-based input recovery are different operations from translation. | [MIT](https://github.com/Mohammad-Hasan-Kaman/kaman-ai-translator/blob/main/LICENSE); inspected text/preview output does not verify translated page geometry or image fidelity. | Inspect extraction quality before translation; do not equate a readable preview with a verified final document. |

## Scientific evaluation and multilingual discovery

| Source | Verified lesson | Scope or license caveat | Adoption in this skill |
| --- | --- | --- | --- |
| [Esposito paper](https://aclanthology.org/2024.lrec-main.557/), [dataset card](https://huggingface.co/datasets/universitytehran/ESPOSITO) | English–Persian scientific parallel data differs from generic translation corpora; the paper also describes a manually validated scientific test set. | Dataset card: CC BY-NC-SA 4.0. Reading the paper does not grant unrestricted reuse of its dataset. No corpus is bundled. | Select comparable scientific domain and register when evaluating terminology or translation quality. |
| [EPOQUE paper](https://aclanthology.org/2024.lrec-main.550/), [dataset card](https://huggingface.co/datasets/universitytehran/EPOQUE) | English–Persian quality estimation uses human direct assessments; the paper describes three annotators per translated sentence. | Dataset card: CC BY-NC-SA 4.0. This is an assessment dataset, not proof of this skill's performance or a substitute for its reviewers. | Record concrete review evidence and unresolved errors; never present a model score or edit distance alone as scientific correctness. |
| [Tatoeba Challenge pair inventory](https://github.com/Helsinki-NLP/Tatoeba-Challenge/blob/master/data/README.md) | Inspected pair rows include Persian with Arabic, German, English, French, Italian, Japanese, Portuguese, Russian, Spanish, Turkish and Chinese. | [Repository data license](https://github.com/Helsinki-NLP/Tatoeba-Challenge/blob/master/LICENSE): CC BY-NC-SA 4.0. Pair sizes and domains differ; no corpus is bundled. | Use the exact pair as a research lead; inspect source variety, domain and sample quality before borrowing terminology. |
| [FLORES-200 documentation](https://github.com/facebookresearch/flores/blob/main/flores200/README.md), [FLORES+ dataset](https://huggingface.co/datasets/openlanguagedata/flores_plus) | Aligned multilingual evaluation distinguishes language and script identifiers, including Persian, Dari and Tajik. | General-domain evaluation; the archived repository and maintained successor have release-specific data terms. No dataset is bundled. | Identify the actual variety and script. Transliteration and a shared script do not establish semantic equivalence. |
| [Natural Instructions task catalog](https://github.com/allenai/natural-instructions/blob/master/tasks/README.md), [Japanese–Persian task](https://github.com/allenai/natural-instructions/blob/master/tasks/task1098_ted_translation_ja_fa.json) | The catalog exposes concrete Persian-target tasks, including Japanese, Spanish, Arabic, Italian, Portuguese, Hebrew, Polish and Galician. | Repository Apache-2.0 does not cover every underlying example; the inspected Japanese–Persian task declares its instance license Unknown. No task instances are copied. | Treat pair entries as discovery evidence, not permission to redistribute or proof of journal translation quality. |
| [Arabic-script biomedical translation](https://github.com/arasheslamii/biomed-mt-arabic-script) | Biomedical transfer experiments address Dari/Urdu targets using Arabic/Persian resources. | Direction matters: this is not validated Urdu-to-Persian scientific translation. Code, adapters and corpora have separate terms. | Verify translation direction and domain before citing a repository as support for a language profile. |

## Original quotations and shared scripts

| Source | Verified lesson | Scope or license caveat | Adoption in this skill |
| --- | --- | --- | --- |
| [Hazm normalizer](https://github.com/roshan-research/hazm/blob/master/hazm/normalizer.py), [tests](https://github.com/roshan-research/hazm/blob/master/tests/test_normalizer.py) | Normalization can change letter forms, remove diacritics and alter digits, separators or quotations. Some transformations precede optional steps. | [MIT](https://github.com/roshan-research/hazm/blob/master/LICENSE); intended NLP normalization is not original-text preservation. | Normalize translated Persian prose only; preserve quoted source text and exact technical spans. |
| [DadmaTools normalizer](https://github.com/Dadmatech/DadmaTools/blob/main/dadmatools/normalizer.py), [character rules](https://github.com/Dadmatech/DadmaTools/blob/main/dadmatools/utils/patterns.py) | Full cleaning can delete numbers and links; whitespace rejoining and broad character folding can damage structured or multilingual text. | No implementation imported; license text was not verified during this review. | Keep raw source intact and limit any cleanup to explicitly selected prose spans. |
| [PALI repository](https://github.com/sinaahmadi/PersoArabicLID), [paper](https://aclanthology.org/2023.vardial-1.8/) | Similar scripts and unconventional spellings complicate language identification. | Language-identification corpora are not scientific translation benchmarks; short and mixed-language spans need contextual review. | Detect language from evidence beyond the script and review mixed-language passages separately. |
| [ScriptNormalization](https://github.com/sinaahmadi/ScriptNormalization), [paper](https://aclanthology.org/2023.acl-long.809/) | Character normalization is a separate task; the real-data study uses Sorani social-media text written with Persian/Arabic conventions. | No verified reuse license; no code/data imported. Findings do not establish Arabic/Urdu-to-Persian scientific accuracy. | Record normalization decisions and preserve originals; do not infer universal cleanup rules from shared glyphs. |
| [Unicode Arabic-script specification](https://www.unicode.org/versions/Unicode17.0.0/core-spec/chapter-9/), [normalization FAQ](https://www.unicode.org/faq/normalization.html) | Urdu letter distinctions and combining marks may carry meaning; compatibility normalization can lose distinctions. | Character standards explain encoding, not the intended language or translation of a passage. | Preserve genuine foreign quotations, diacritics, identifiers and notation; a targeted documented checker exception must not disable unrelated checks. |

## Context, completeness and review

| Source | Verified lesson | Scope or license caveat | Adoption in this skill |
| --- | --- | --- | --- |
| [Translation-agent](https://github.com/andrewyng/translation-agent) | Draft, reflection and revision benefit from context; evaluation must distinguish sentence metrics from document judgments. | MIT; no runtime imported. Repeated passes by one model are not independent reviewers. | Separate source-fidelity review from Persian fluency review and identify the actual review arrangement. |
| [Translate-book issue 7](https://github.com/deusyu/translate-book/issues/7) | A reader reports name and gender drift across chunks. | Reported experience, not a universal measured failure rate; no source copied. | Carry neighboring context, referents and term decisions across chunks without duplicating overlap in output. |
| [Translation validation](https://github.com/Chael-Chael/zotero-translate-skill/blob/main/skills/zotero-translate/scripts/validate_translations.py), [Co-op Translator](https://github.com/Azure/co-op-translator) | Stable IDs, source hashes and missing/duplicate segment checks help expose incomplete or stale output. | Zotero skill AGPL-3.0; Co-op Translator MIT. Implementations are not imported. | Keep source-location IDs and source revisions; repeated identical paragraphs remain separate locations. Never mark a truncated part complete. |
| [WMT MQM evaluation](https://github.com/google/wmt-mqm-human-evaluation) | Review records can identify an error span, category and severity separately. | Published professional evaluation does not certify this skill or its host model. | Record accuracy, terminology, fluency and presentation errors with evidence; unresolved meaning-changing errors block completion. |
| [wtpsplit](https://github.com/segment-any-text/wtpsplit), [XLIFF 2.1](https://docs.oasis-open.org/xliff/xliff-core/v2.1/xliff-core-v2.1.html) | Segmentation depends on language/domain, while aligned source/target units need stable identity and state. | No segmentation model or XLIFF implementation imported. | Use semantic boundaries and model context limits; update coverage/review state when source segments change. |

## Page geometry and image fidelity

| Source | Verified lesson | Scope or license caveat | Adoption in this skill |
| --- | --- | --- | --- |
| [PyMuPDF images](https://pymupdf.readthedocs.io/en/latest/recipes-images.html), [page API](https://pymupdf.readthedocs.io/en/latest/page.html) | Original image extraction differs from rasterized clipping; rotated page rectangles and PDF page boxes can differ. | Resolution metadata alone does not prove retained detail. | Inventory physical page boxes/orientation and image pixels; prefer original/vector assets and use source-aware sampling when cropping. |
| [PLOS figure guidance](https://journals.plos.org/plosone/s/figures) | Raising nominal resolution does not restore missing image information. | Publication guidance, not permission to reconstruct scientific evidence. | Seek a better original or rerender vector artwork before enhancing a derivative; preserve aspect ratio and compare scientific marks against the original. |
| [TeX geometry](https://ctan.org/pkg/geometry), [CSS page size](https://developer.mozilla.org/en-US/docs/Web/CSS/Reference/At-rules/@page/size) | Both output paths can specify physical page dimensions. | Mixed-size documents and renderer behavior still require output inspection. | Set dimensions from source inventory and verify the resulting pages; never silently substitute A4 for a different book size. |
| [PDFMathTranslate Persian/Arabic report](https://github.com/PDFMathTranslate/PDFMathTranslate/issues/1175), [BabelDOC](https://github.com/funstory-ai/BabelDOC) | Layout-preserving translation can still encounter script shaping/direction problems; formula/context handling does not establish Persian rendering. | Reported issue and project-specific tested scope; no AGPL runtime imported. | Inspect final Persian shaping, searchable text, equations and figure placement with the actual chosen renderer. |

## Using new evidence

For each encountered source language, confirm the language variety, translation
direction, scientific domain and license of the specific material. Add only a
verified lesson that changes a real translation decision. Keep unresolved resource
gaps explicit. Source fidelity, original scientific figures and complete coverage
remain required even when a draft reads smoothly or passes mechanical checks.


## Format-identity and nonpainting-layer audit (2026-10-03)

These are adopted format/API lessons, not third-party code or model imports.

| Primary source | Decision applied here | Boundary |
| --- | --- | --- |
| [PyMuPDF operation log](https://pymupdf.readthedocs.io/en/latest/functions.html#Page.get_bboxlog), [OCRmyPDF](https://github.com/ocrmypdf/OCRmyPDF) | Verify that an OCR overlay contains only invisible text; add path/shading/nested-form refusal and unchanged-render controls. | OCR confidence and semantic correctness still need source comparison. No second OCR engine is made mandatory. |
| [Open XML header relationships](https://learn.microsoft.com/en-us/office/open-xml/word/how-to-replace-the-header-in-a-word-processing-document), [Open XML SDK](https://github.com/dotnet/Open-XML-SDK), [python-docx](https://github.com/python-openxml/python-docx) | Resolve supported secondary stories by declared package type rather than conventional generated filenames; verify identical untouched package members and actual Writer rendering. | This remains a bounded Transitional OOXML subset, not full-schema or all-viewer certification. |
| [Python bisect performance notes](https://docs.python.org/3.10/library/bisect.html#performance-notes), [Hypothesis](https://github.com/HypothesisWorks/hypothesis) | Precompute location keys and compact newline indexes; use exhaustive-offset differential fixtures and deterministic traversal assertions. | Tests use the existing standard-library unittest harness; no timing threshold or new property-test dependency is required. |
| [Spec Kit](https://github.com/github/spec-kit) | Keep maintenance research, requirements, task evidence and final convergence in the owner's selected local feature and configured chain. | Local Rules, hooks and installed commands govern the actual sequence; this reference does not replace or publish them. |

Larger layout pipelines such as [Docling](https://github.com/docling-project/docling),
[BabelDOC](https://github.com/funstory-ai/BabelDOC) and
[PDFMathTranslate-next](https://github.com/PDFMathTranslate/PDFMathTranslate-next)
remain optional comparison candidates, not substitutes for byte-preserving edits
or verified Persian rendering. Evaluate them on the same source-located corpus,
including equations, captions, units, RTL and figure fidelity; record runtime,
model-weight licensing and hardware costs separately before choosing an adapter.
