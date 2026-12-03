<script lang="ts">
	// The four moves of a bootstrapping, as a passive stepper: the current move is bold and blue.
	let { x = 0, y = 0, active = 0 }: { x?: number; y?: number; active?: number } = $props();
	const moves = ['riscalare', 'girare', 'leggere', 'cambiare chiave'];
	const W = 160;
</script>

<g transform="translate({x} {y})" aria-hidden="true">
	<line x1="6" y1="10" x2={3 * W + 6} y2="10" stroke="var(--line)" stroke-width="2" />
	{#each moves as m, i (m)}
		<circle cx={i * W + 6} cy="10" r={i === active ? 7 : 5} fill={i === active ? 'var(--accent)' : i < active ? 'color-mix(in srgb, var(--accent) 45%, var(--line))' : 'var(--line)'} class="anim" />
		<text x={i * W + 6} y="38" text-anchor="middle" font-size="14" font-weight={i === active ? 650 : 450} fill={i === active ? 'var(--accent)' : 'var(--secondary)'}>{m}</text>
	{/each}
</g>
