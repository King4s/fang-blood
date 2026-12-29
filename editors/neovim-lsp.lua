vim.api.nvim_create_autocmd("FileType", {
  pattern = { "fang", "fg", "fbg" },
  callback = function(ev)
    vim.lsp.start({
      name = "fang-blood",
      cmd = { "fang-blood", "lsp" },
      root_dir = vim.fs.root(ev.buf, { "fang-blood.toml", ".git" }),
    })
  end,
})
