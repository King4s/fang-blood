# Editor Integration (`fang-blood lsp`)

`fang-blood lsp` exposes live `textDocument/publishDiagnostics`, `textDocument/documentSymbol`, proof + model-check CodeLens, and Zword provenance hover over stdio.

- **VS Code:** copy `vscode-settings.json` into `.vscode/settings.json` (with any generic LSP client extension).
- **Zed:** merge `zed-settings.json` into `~/.config/zed/settings.json`.
- **Neovim:** source `neovim-lsp.lua` in your config (`nvim-lspconfig` optional; uses native `vim.lsp.start`).
