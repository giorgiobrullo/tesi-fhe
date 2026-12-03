<script lang="ts">
	let { step }: { step: number } = $props();
	const S = 120, C = 200;
	const raw = { a1: [0.9, 1.2], a2: [0.56, 0.42], l: [-1.04, 0.78] };
	const unit = { a1: [0.6, 0.8], a2: [0.8, 0.6], l: [-0.8, 0.6] };
	const P = (v: number[]) => [C + S * v[0], C - S * v[1]];
	const pts = $derived(step === 0 ? raw : unit);
	const items = [
		{ k: 'a1', name: 'Anna, foto 1', color: 'var(--accent)' },
		{ k: 'a2', name: 'Anna, foto 2', color: 'var(--accent)' },
		{ k: 'l', name: 'Luca', color: 'var(--secondary)' }
	] as const;
</script>

<svg viewBox="0 0 400 400">
	<line x1="20" y1={C} x2="380" y2={C} stroke="var(--line)" />
	<line x1={C} y1="20" x2={C} y2="380" stroke="var(--line)" />
	<circle cx={C} cy={C} r={S} fill="none" stroke="var(--secondary)" stroke-dasharray="4 5" class="anim" style="opacity:{step >= 1 ? 1 : 0}" />
	<text x={C + S * 0.72} y={C + S * 0.86} font-size="12" fill="var(--secondary)" class="anim" style="opacity:{step >= 1 ? 1 : 0}">lunghezza 1</text>
	{#each items as it (it.k)}
		{@const p = P(pts[it.k])}
		<line x1={C} y1={C} x2={p[0]} y2={p[1]} stroke={it.color} stroke-width="2" opacity=".45" />
		<g class="anim" style="transform:translate({p[0]}px,{p[1]}px)">
			<circle r="7" fill={it.color} />
			<text x={it.k === 'l' ? -12 : 12} y={it.k === 'a2' ? 16 : -10} text-anchor={it.k === 'l' ? 'end' : 'start'} font-size="13" fill="var(--text)">{it.name}</text>
		</g>
	{/each}
	{#if step >= 2}
		{@const a = P(unit.a1)}{@const b = P(unit.a2)}{@const l = P(unit.l)}
		<line x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]} stroke="var(--accent)" stroke-width="3" pathLength="1" class="a-draw" style="--d:200ms" />
		<line x1={a[0]} y1={a[1]} x2={l[0]} y2={l[1]} stroke="var(--secondary)" stroke-width="1.5" pathLength="1" class="a-draw" style="--d:700ms" />
		<text x={(a[0] + b[0]) / 2 + 10} y={(a[1] + b[1]) / 2 - 4} font-size="13" fill="var(--accent)" class="mono a-fade" style="--d:800ms">d² = 0,08</text>
		<text x={(a[0] + l[0]) / 2} y={(a[1] + l[1]) / 2 - 10} text-anchor="middle" font-size="13" fill="var(--secondary)" class="mono a-fade" style="--d:1300ms">d² = 2</text>
	{/if}
</svg>
