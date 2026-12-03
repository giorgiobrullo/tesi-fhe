<script lang="ts">
	let { step }: { step: number } = $props();
	const scores = [412, 388, 451, 260, 501, 377, 433, 295];
	const X = [40, 175, 300, 420], H = 40, Y0 = 34;
	type N = { id: number; s: number; y: number };
	const l0: N[] = scores.map((s, i) => ({ id: i + 1, s, y: Y0 + i * H }));
	const up = (arr: N[]) => {
		const out: N[] = [];
		for (let i = 0; i < arr.length; i += 2) {
			const [l, r] = [arr[i], arr[i + 1]];
			const w = r.s < l.s ? r : l;
			out.push({ ...w, y: (l.y + r.y) / 2 });
		}
		return out;
	};
	const l1 = up(l0), l2 = up(l1), l3 = up(l2);
	const levels = [l0, l1, l2, l3];
	const shown = $derived(step === 0 ? 2 : 4);
	const T = 273;
</script>

<svg viewBox="0 0 540 380">
	{#each levels as lv, k (k + '-' + shown)}
		{#if k < shown}
			{#each lv as n (n.id + '-' + k)}
				{#if k > 0}
					{@const prev = levels[k - 1].filter((p) => Math.abs(p.y - n.y) <= H * 2 ** (k - 1) / 2 + 1)}
					{#each prev as p (p.id)}
						<path d="M{X[k - 1] + 92} {p.y} H{(X[k - 1] + 92 + X[k]) / 2} V{n.y} H{X[k]}" fill="none" stroke={p.id === n.id ? 'var(--accent)' : 'var(--line)'} stroke-width={p.id === n.id ? 2 : 1} pathLength="1" class="draw" style="animation-delay:{(k - (step === 0 ? 1 : 1)) * 650}ms" />
					{/each}
				{/if}
				<g class="pop" style="animation-delay:{k === 0 ? 0 : (k - 1) * 650 + 450}ms">
					<rect x={X[k]} y={n.y - 14} width="92" height="28" rx="8" fill={k === 3 ? 'var(--m0)' : 'var(--panel)'} stroke={k > 0 ? 'var(--accent)' : 'var(--line)'} />
					<text x={X[k] + 10} y={n.y + 5} font-size="13" fill="var(--text)">ID {n.id}</text>
					<text x={X[k] + 82} y={n.y + 5} text-anchor="end" font-size="13" class="mono" fill="var(--secondary)">{n.s}</text>
				</g>
				{#if step >= 2 && k > 0}
					<text x={X[k] + 46} y={n.y - 20} text-anchor="middle" font-size="10" fill="var(--accent)" class="pop" style="animation-delay:{(k - 1) * 300}ms">ID · soglia</text>
				{/if}
			{/each}
		{/if}
	{/each}
	{#if step >= 3}
		<path d="M{X[3] + 46} {l3[0].y + 14} V{l3[0].y + 60}" stroke="var(--accent)" stroke-width="2" />
		<rect x={X[3] - 14} y={l3[0].y + 60} width="120" height="54" rx="10" fill="var(--panel)" stroke="var(--success)" stroke-width="1.5" />
		<text x={X[3] + 46} y={l3[0].y + 82} text-anchor="middle" font-size="13" class="mono" fill="var(--text)">260 ≤ {T}</text>
		<text x={X[3] + 46} y={l3[0].y + 102} text-anchor="middle" font-size="14" font-weight="600" fill="var(--success)">risposta: ID 4</text>
	{/if}
</svg>

<style>
	.draw{stroke-dasharray:1;stroke-dashoffset:1;animation:draw .7s ease forwards}
	@keyframes draw{to{stroke-dashoffset:0}}
	.pop{opacity:0;animation:pop .5s ease forwards}
	@keyframes pop{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
	@media (prefers-reduced-motion:reduce){.draw,.pop{animation:none;opacity:1;stroke-dashoffset:0}}
</style>
