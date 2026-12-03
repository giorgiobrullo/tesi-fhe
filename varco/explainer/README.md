# Varco, come funziona

Pagina che spiega da zero come Varco riconosce un volto su dati cifrati, con grafici che si animano allo scorrere. Una seconda pagina, `/sintesi`, riassume il percorso in una sola vista a schermo intero, da usare all'orale. Lo stile riprende quello della pagina web del server (`server/static/session-demo.css`).

SvelteKit con `adapter-static`: ogni pagina è prerenderizzata e la cartella `build/` si può servire con qualsiasi web server.

```sh
bun install
bun run dev      # sviluppo
bun run build    # sito statico in build/
BASE_PATH=/come-funziona bun run build   # se servito sotto un percorso
```

Gli esempi sono semplificati e seguono quelli del capitolo 2 della tesi: quadrante con Q = 64 e Δ = 16, ruota con L = 16, score 459 contro 470. I numeri del prototipo, cioè 2.048 caselle, blocchi da 128, 859 CMux e i tempi con 120 iscritti, vengono dai capitoli 4 e 5.
