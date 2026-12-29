---
title: "Editor support"
description: "Syntax highlighting, language server, and editor extensions for Ferric configuration files."
---

Editor integrations for Ferric configuration files (`.conf` and `.ferric`) provide syntax highlighting, formatting, completions, and diagnostics. They help anyone who edits Ferric configuration by hand.

## Feature overview

| Feature                   | Description                                                                          |
| ------------------------- | ------------------------------------------------------------------------------------ |
| **Syntax highlighting**   | TextMate grammar and tree-sitter grammar for `.conf` / `.ferric` files               |
| **Language server (LSP)** | `ferric-language-server` (offers formatting, directive completions, and diagnostics) |
| **VS Code extension**     | Official extension bundling syntax highlighting and LSP                              |
| **Zed extension**         | Official extension for Zed (submission under review)                                 |
| **Neovim**                | Manual configuration using tree-sitter and LSP                                       |

## Syntax highlighting

Two independent grammars give syntax highlighting. Use the one compatible with your editor.

### TextMate grammar

The [ferronweb/ferronconf](https://github.com/ferronweb/ferronconf) repository hosts the TextMate grammar and distributes it as `ferric.tmLanguage.json`.

```text
https://raw.githubusercontent.com/ferronweb/ferronconf/refs/heads/main/ferron.tmLanguage.json
```

This grammar works with any editor that accepts TextMate grammars, including:

- **Visual Studio Code** and forks (via the VS Code extension below, or manual grammar installation)
- **Sublime Text**
- **Atom**
- **BBEdit**

### tree-sitter grammar

The [ferronweb/tree-sitter-ferron](https://github.com/ferronweb/tree-sitter-ferron) repository hosts the tree-sitter grammar and publishes it as `tree-sitter-ferron` on [npm](https://www.npmjs.com/package/tree-sitter-ferron) and [crates.io](https://crates.io/crates/tree-sitter-ferron).

This grammar works with editors that use tree-sitter, including:

- **Neovim** (via `nvim-treesitter`)
- **Zed** (via the Zed extension below, or manual grammar installation)
- **Helix**
- **Emacs** (via `tree-sitter`)

## Language server (LSP)

The Ferric language server offers:

- **Formatting**: formats `.conf` files with the same rules as `ferric-fmt`
- **Directive completions**: suggests valid directives based on the loaded module set and current block context
- **Diagnostics**: reports parse errors, unknown directives, and invalid configurations, based on the same validation logic as `ferric validate`

### Installation

[npm](https://www.npmjs.com/package/ferric-language-server) and [crates.io](https://crates.io/crates/ferric-language-server) carry the `ferric-language-server` package.

```bash
npm install -g ferric-language-server
```

Prebuilt binaries are also available from [GitHub releases](https://github.com/ferronweb/ferron-language-server/releases) and from [dl.ferron.sh](https://dl.ferron.sh/ferron-language-server).

### Configuration

The language server accepts the following options:

| Option     | Default | Description                                                                                                              |
| ---------- | ------- | ------------------------------------------------------------------------------------------------------------------------ |
| `--ferric` | none    | Path to the directory containing the `ferric` binary (used for validation) and `ferric-fmt` binary (used for formatting) |

## VS Code

`Ferric.ferric` publishes the official VS Code extension as **Ferric**:

- [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=Ferric.ferric)
- [Open VSX Registry](https://open-vsx.org/extension/Ferric/ferric)

The extension bundles the TextMate grammar and the language server, so you do not need a separate installation.

### Manual setup

If you prefer not to use the extension, you can install the TextMate grammar manually:

1. Download the grammar file:

   ```bash
   curl -L https://raw.githubusercontent.com/ferronweb/ferronconf/refs/heads/main/ferron.tmLanguage.json \
     -o ~/.vscode/extensions/ferric.tmLanguage.json
   ```

2. Install the language server separately (see [Installation](#installation)) and point the LSP client of the editor at it.

## Zed

The [ferronweb/ferron-zed](https://github.com/ferronweb/ferron-zed) repository hosts the official Zed extension. The Zed extension registry does not yet carry it (the submission is under review), but you can install it manually:

1. Clone the extension:

   ```bash
   git clone https://github.com/ferronweb/ferron-zed.git
   cd ferric-zed
   ```

2. Install it as a development extension with the "Install Dev Extension" button in Extensions.

3. Restart Zed.

The extension bundles the tree-sitter grammar and configures the language server automatically.

## Other editors

Any editor that supports TextMate grammars or tree-sitter can use Ferric syntax highlighting. Editors that support the Language Server Protocol can use the Ferric language server for completions and diagnostics.

For an editor without a dedicated extension:

1. Associate `.conf` or `.ferric` files with the Ferric language.
2. Install the TextMate or tree-sitter grammar.
3. Point the LSP client at the `ferric-language-server` binary.

## See also

- [Syntax and file structure](/docs/configuration/fundamentals/syntax)
- [Configuration formatting](/docs/configuration/fundamentals/formatting) (`ferric-fmt` for formatting `.conf` files)
- [Configuration validation](/docs/configuration/fundamentals/validation)
- [Configuration doctor](/docs/configuration/fundamentals/doctor)
