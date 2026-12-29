---
title: "Editor support"
description: "Syntax highlighting for Ferric configuration files with the grammars of Ferron 3, and what the language server can't do."
---

There are no editor extensions for Ferric. The syntax of the configuration is the same as in Ferron 3, so the syntax highlighting of the Ferron project also works for Ferric `.conf` files.

## Syntax highlighting

The Ferron project has two independent grammars. Use the one that your editor supports.

- **TextMate**: [`ferron.tmLanguage.json`](https://raw.githubusercontent.com/ferronweb/ferronconf/refs/heads/main/ferron.tmLanguage.json) in the [ferronweb/ferronconf](https://github.com/ferronweb/ferronconf) repository, for example for Visual Studio Code and Sublime Text.
- **tree-sitter**: the [ferronweb/tree-sitter-ferron](https://github.com/ferronweb/tree-sitter-ferron) repository, for example for Neovim, Helix, Emacs and Zed.

These grammars do not know the extension `.ferric`. Use `.conf`, or tell the editor to treat `.ferric` files as the Ferron language.

## Formatting and validation

The language server of the Ferron project runs the programs of Ferron, not those of Ferric. Use these commands instead:

```bash
ferric-fmt ferric.conf
ferric validate -c ferric.conf
```

## See also

- [Syntax and file structure](/docs/configuration/fundamentals/syntax)
- [Configuration formatting](/docs/configuration/fundamentals/formatting)
- [Configuration validation](/docs/configuration/fundamentals/validation)
- [Configuration doctor](/docs/configuration/fundamentals/doctor)
