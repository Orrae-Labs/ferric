# Known behaviour bugs (standards pass)

Found while applying the Rust standards (rust-practices.md, doc-version 6) to the codebase. The entries below were still present after the fix commits from 409c0563 on: each one changes observable behaviour, so each needs its own `fix:` commit with docs/ and CHANGELOG.md updates and a test. Items marked FIXME also have a `// FIXME:` comment at the code.

The text comes from automated reviewers that read the code and, where a claim depends on a dependency, its source. Confidence is the reviewer's own. Verify each item before fixing it. Line numbers refer to the tree when the item was found and may have moved.

Fixed and refuted entries are deleted from this list, so the counts below only say what each batch found and fixed at first. Entries that need a security decision first are tracked outside this list. Some entries describe the same defect from different reviewers.

- Pilot: 23 found, 3 fixed.
- Batch 1: 179 found, 26 fixed.
- Batch 2: 181 found, 22 fixed.
- Batch 3: 163 found, 65 fixed.
- Batch 4: 144 found, 5 fixed.

## Batch 1

### FIXME left in code

### ferron-config-json

### ferron-doctest





### ferron-passwd

### ferron-serve

## Batch 2



## Batch 3

### FIXME left in code

## Batch 4

### FIXME left in code



