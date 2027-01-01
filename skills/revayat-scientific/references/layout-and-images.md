# Page dimensions and image fidelity

Required for every paper/book translation with fixed pages or figures. Read at
intake, before rendering and during final inspection. The source controls physical
page/book dimensions, orientation and image fidelity. User-approved changes are
recorded exceptions. A4 is a template example, not permission to resize a source.

## Record the physical source

Add to `inventory.md`: page count; width/height in points or millimetres; rotation;
MediaBox, CropBox, TrimBox and BleedBox where present; mixed-size page ranges;
cover versus body size; and the intended print size. One PDF point is 1/72 inch.
A scan's pixel dimensions or a filename containing A4 do not establish paper size.
For a source with no fixed page size, use the user's size; otherwise explicitly
record the chosen output size rather than claiming it was preserved.

Use installed tools to measure, for example:

```bash
pdfinfo -box -f 1 -l PAGE_COUNT "$WORK/source/paper.pdf"
```

Inspect all page classes. A displayed PDF rectangle reflects displayed rotation/cropping;
`page.mediabox`, `page.cropbox`, `page.trimbox`, `page.bleedbox` and `page.rotation`
provide the separate geometry. A TrimBox may default to CropBox when not explicitly
present. Do not confuse a crop with the original sheet or discard print bleed.

Set the editable template before drafting. For a 152.4 × 228.6 mm source, for example:

```tex
\usepackage[paperwidth=152.4mm,paperheight=228.6mm,margin=2.2cm]{geometry}
```

```css
@page { size: 152.4mm 228.6mm; margin: 2.2cm; }
:root { --print-figure-max-height: 135mm; }
```

Those numbers are illustrative; use measured source dimensions and suitable source
margins. Remove conflicting class/geometry paper options. Preserve mixed-size or
landscape sections with an engine that supports them; if the chosen path cannot,
report the limitation and obtain an explicit size-change decision. Do not silently
fit every page onto A4, stretch content or shrink type until it is unreadable.
Page count may grow from faithful Persian reflow; retain source-location mapping
and regenerate the contents page. Preserving dimensions does not promise identical
line breaks or pagination. An exact-facsimile request needs a separate layout plan.

The HTML template's print-only figure height budget is `200mm` for the example
A4 sheet with 22 mm top and bottom margins. Its 253 mm page body leaves 53 mm
for the caption, figure spacing and body spacing. Update
`--print-figure-max-height` beside `@page` for each measured page geometry:
subtract the actual top/bottom margins, body and figure spacing and the expected
caption height from the physical page height. The 135 mm example above is
illustrative for a short caption. Measure long or multi-line captions and use a
smaller budget or a reviewed layout exception; never assume every figure/caption
will fit automatically. Keep the source page dimensions unchanged.

The print limit reduces oversized displayed artwork proportionally; it does not
resample the original image or change screen sizing. Check effective PPI and
legibility at the resulting print size. When a renderer ignores HTML image sizing
attributes, express the intended width in CSS and verify the printed size. For
inline SVG, add `class="print-fit"` only after verifying a valid scaling
`viewBox` and aspect-preserving alignment (for example
`preserveAspectRatio="xMidYMid meet"`). SVG without a scaling viewBox or with
non-aspect-preserving alignment needs an explicitly checked vector layout; do not
apply the class and risk clipping or distorting the artwork.

## Preserve inline styles and text fit

Keep bold, italic, bold-italic, superscripts, subscripts, small-caps and inline
code/math as styled runs or spans in DOCX, LaTeX and HTML-PDF. Use format-native
styles with Vazirmatn Regular/Bold as the default Persian faces; keep required
math or code fonts. Do not flatten styled text into plain runs.

At layout, file re-check and final review, verify that Persian expansion causes
no clipping or overflow in table cells, figure captions, columns, headers,
footers or callouts. Set leading to prevent overlap of ascenders, descenders and
diacritics. Keep the source font-size hierarchy for each role. Compare the source
inventory with the candidate: no chapter or section heading, caption, table
header or cell, footnote or callout may be unintentionally untranslated.

## Preserve image information

For each figure, record original file or PDF object/page, vector/raster kind,
pixel width/height, bit depth, color interpretation, source DPI where present,
intended printed width/height, effective PPI and any derivative. Keep untouched
originals, aspect ratio, orientation, labels, scale bars, subfigure relationships
and source order. Never mirror figures for RTL. When exporting DOCX or PDF,
retain the original pixel dimensions, bit depth, color interpretation and DPI.
Disable lossy downscaling and unnecessary recompression; if the export cannot
preserve these properties, report the limitation before delivery.

Effective PPI is `pixels / printed_inches`, separately for width and height.
Changing a DPI tag alone changes neither pixel detail nor the printed result's
actual information. Prefer original publisher assets or embedded image extraction.
Preserve vector artwork when the renderer supports it; a screenshot is not a vector.
Compare extracted images with the page because masks, Decode settings and clipping
can change appearance. A page preview is inspection evidence, not the figure asset.

### Crop figures from PDF pages

Set the minimum resolution for each raster crop with `--dpi`.

```bash
"$REVAYAT" crop "$WORK/source/paper.pdf" --out "$WORK/figures" --map "$WORK/figures-map.tsv" --dpi 300
```

`--dpi` defaults to 300. The helper raises sampling to retain higher embedded-image
density in the crop. This prevents a fixed low-resolution render from becoming
the new master. It remains a rasterized derivative with the detail available at
the chosen sampling density. Vector line art may need a higher selected minimum.
Oversized crops fail before downsampling. Extract an original or vector asset or
make a smaller faithful crop instead.

After publishing the batch, the CLI prints `crop-source-figures: published=N` to
stdout. Each crop gets a line on stderr with its one-based `crop` index, chosen
`dpi`, and exact PNG `width` and `height` in pixels. The order is PDF page number,
then map row within each page, followed by the cover and author crops if requested.
The lines omit all filenames and paths.

Crop uses the shared bounded read-only PDF admission: at most 512 MiB,
10000 pages and 200000 objects, with encrypted and parser-repaired inputs refused.
An otherwise admitted signature-bearing source can produce a raster derivative;
this does not authenticate its signature or rewrite its original bytes. The separate
50-million-pixel crop ceiling and source-density preservation remain unchanged.

The full crop map is validated before any output is replaced. Use unique IDs and
positive one-based PDF page numbers. Ambiguous clusters, covers or portraits require
reviewed coordinates: a CSV/TSV header `figure_id,pdf_page,x0,y0,x1,y1` defines exact
rectangles in the normalized displayed page coordinate system, in PDF points.
The helper reports ambiguity instead of choosing the largest candidate.

Run `revayat-scientific figures PATH` to prepare figures with the native Rust decoder.
The command checks all destinations and stages each conversion before it publishes
the batch. It keeps non-PNG originals in place. An in-place
PNG conversion preserves a byte-exact `.orig`. Existing conflicting originals or
case/name collisions fail without replacement. Single-frame supported 8-bit images
retain compatible ICC/DPI metadata and displayed EXIF orientation. Unsupported
high-depth, multi-frame or incompatible-profile conversions are refused. PNG
gamma/chromaticity/sRGB metadata and combined transformed EXIF/XMP orientation
also require a reviewed specialist workflow rather than silently dropping metadata; preserve
the original and choose an explicitly reviewed specialist workflow. `--check` is
read-only and cannot pass when faithful inspection is unavailable.

A dark-background original is not necessarily an inverted extraction. Compare it
with the source instead of changing its intensities to satisfy a heuristic. After
an actual comparison, use the per-image hash-bound decision described in
[reviewing legitimate dark figures](figure-review.md). This clears only that
image's darkness finding; unsupported depth/frames, transparency and other checks
still apply. The helper never creates review approvals automatically.

## Improve poor images without inventing evidence

Act when a figure is blurred, pixelated or unreadable at its intended print size:

1. Retrieve a higher-quality original from the same document/version, publisher
   supplement or user-supplied assets. Verify figure identity, labels and data.
2. For vector artwork, rerender at the needed density or keep the vector. For a
   poor scan, prefer a better scan. Preserve the old source and provenance.
3. If only a raster exists, make a separate derivative with a supported image tool.
   Conservative resampling may improve display smoothness; it does not recover
   lost detail. Apply any sharpening/noise reduction only when comparison shows
   that data, text, edges and color meaning are unchanged.
4. Scientific plots, microscopy, scans, gels and measurement images must not gain
   synthetic labels, points, bands, structures or textures. Do not use generative
   reconstruction as scientific evidence. Redraw a diagram only from verified
   original vector/data and when that transformation is explicitly authorized.
5. Compare original and derivative at native pixels and intended print size.
   Keep the original if the transformation changes meaning or does not help.
   If quality cannot be improved faithfully, record the limitation and request a
   better original instead of marking the figure repaired.

Record the tool/version, operation, before/after pixels and PPI, parameters,
source/derivative paths, observed improvement and inspection result in the job
inventory and translation log. Never overwrite the only original. Existing figure
flattening keeps an `.orig` backup but is not a general resolution enhancer.

## Verify embedded figures and file integrity

In Stages 5 and 6, compare embedded figures with the source assets for pixel
dimensions, bit depth, color interpretation, DPI and crispness at native pixels
and intended print size. Check DOCX archive integrity by reopening and checking
package parts, media and relationships. Check PDF integrity by reopening,
checking page and image objects, and rendering representative pages.

## Verify the delivered PDF

Measure final physical dimensions with the same method as the source. Compare
width, height, orientation and applicable print boxes against the recorded page
classes; allow only recorded numeric rounding (for example 0.5 PDF point), not a
paper-format substitution. Reflow pages must use their intended source page class.

Inspect every low-resolution or modified figure and every mixed-size/landscape page,
in addition to the normal page samples. Check clipping, glyphs, labels, aspect ratio
and effective output PPI. Missing detail cannot be excused by a larger file size.
The generic build `--verify` checks rendering and Persian extraction; it does **not**
automatically compare the source's geometry or every image's resolution. The agent
must perform and record these comparisons before claiming dimensions/quality passed.

Technical evidence and publisher guidance: [research-sources.md](research-sources.md).
