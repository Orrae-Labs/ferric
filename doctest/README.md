# Documentation testing for Ferric

This directory contains a program that would test the configuration examples (`ferric` code blocks) in the documentation.

To run it, run this command from the project root:

```bash
cargo xtask check configs
```

This also builds the Ferric binary, because the program checks the configuration examples with its `ferric validate` command. The program gets the path of the binary as its argument.
