<script lang="ts">
	// A labelled row of small boxes, used for vectors such as the mask a or the key s.
	let {
		x = 0, y = 0, values, label = '', sub = '', cw = 54, ch = 44, tone = 'var(--panel)', stroke = 'var(--line)', hidden = false, hi = -1
	}: { x?: number; y?: number; values: (string | number)[]; label?: string; sub?: string; cw?: number; ch?: number; tone?: string; stroke?: string; hidden?: boolean; hi?: number } = $props();
</script>

<g class="anim" style="transform:translate({x}px,{y}px)">
	{#if label}<text x="-14" y={ch / 2 + 6} text-anchor="end" font-size="19" font-family="var(--serif)" font-style="italic" fill="var(--text)">{label}</text>{/if}
	{#each values as v, i (i)}
		<rect x={i * (cw + 6)} y="0" width={cw} height={ch} rx="9" fill={tone} stroke={i === hi ? 'var(--accent)' : stroke} stroke-width={i === hi ? 2.5 : 1} />
		<text x={i * (cw + 6) + cw / 2} y={ch / 2 + 6} text-anchor="middle" font-size="17" class="mono" fill="var(--text)">{hidden ? '?' : v}</text>
	{/each}
	{#if sub}<text x={values.length * (cw + 6) + 8} y={ch / 2 + 5} font-size="13" fill="var(--secondary)">{sub}</text>{/if}
</g>
