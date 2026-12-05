---
name: pdf-tools
description: Extract text and tables from PDF files, merge PDFs and fill simple forms.
allowed-tools: Read, Bash(python scripts/*)
---

# PDF tools

Use this skill when the user asks to read, split, merge or fill a PDF.

## Requirements

First, run `pip install pypdf pdfplumber` if the packages are missing.

## Extracting text

Run `python scripts/extract.py <file.pdf>`. It prints one page per block. For tables, pass
`--tables` and the script returns CSV.

## Merging

1. Collect the files in the order the user wants.
2. Run `python scripts/extract.py --merge out.pdf a.pdf b.pdf`.
3. Tell the user where the merged file is.

Never overwrite the user's original files.
