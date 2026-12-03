<script lang="ts">
	let { step }: { step: number } = $props();
	const W = 92, X0 = 86, Y = 110;
	// four items, each with its starting slot; after ×X they move one slot right, the last wraps with a minus sign
	const items = [0, 1, 2, 3];
	const slot = (i: number) => (step >= 1 ? (i + 1) % 4 : i);
	const label = (i: number) => (step >= 1 && i === 3 ? '−t₃' : ['t₀', 't₁', 't₂', 't₃'][i]);
</script>

<svg viewBox="0 0 540 340">
	{#if step <= 1}
		{#each [0, 1, 2, 3] as k (k)}
			<rect x={X0 + k * W} y={Y} width={W - 10} height="70" rx="10" fill="var(--subtle)" stroke="var(--line)" />
			<text x={X0 + k * W + (W - 10) / 2} y={Y + 96} text-anchor="middle" font-size="12" fill="var(--secondary)">{['1', 'X', 'X²', 'X³'][k]}</text>
		{/each}
		{#each items as i (i)}
			<g class="anim" style="transform:translate({X0 + slot(i) * W}px,{Y}px)">
				<rect width={W - 10} height="70" rx="10" fill={step >= 1 && i === 3 ? 'var(--m2)' : 'var(--panel)'} stroke={step >= 1 && i === 3 ? 'var(--warning)' : 'var(--accent)'} />
				<text x={(W - 10) / 2} y="44" text-anchor="middle" font-size="22" class="mono" fill="var(--text)">{label(i)}</text>
			</g>
		{/each}
		<text x="270" y="60" text-anchor="middle" font-size="15" fill="var(--text)">{step === 0 ? 'un polinomio è una lista di numeri' : 'moltiplicare per X: tutto avanza di un posto'}</text>
		{#if step === 1}<text x="270" y="290" text-anchor="middle" font-size="14" fill="var(--warning)">l'ultimo torna in testa con il segno cambiato</text>{/if}
	{:else if step === 2}
		<g font-size="20" class="mono" text-anchor="middle">
			<text x="270" y="70" fill="var(--secondary)" font-size="14">query (2, −1) e riferimento (1, 1), scritto al contrario</text>
			<text x="270" y="130" fill="var(--text)">(2 − X) · (1 + X)</text>
			<text x="270" y="190" fill="var(--text)">= 2 + <tspan fill="var(--accent)" font-weight="700">1</tspan>·X − X²</text>
			<text x="270" y="250" fill="var(--accent)" font-size="16">1 = 2·1 + (−1)·1, il prodotto scalare</text>
		</g>
	{:else}
		<rect x="40" y="90" width="460" height="130" rx="16" fill="var(--panel)" stroke="var(--success)" stroke-width="1.5" />
		{#each Array(48) as _, k (k)}
			<rect x={58 + (k % 16) * 27} y={110 + Math.floor(k / 16) * 32} width="21" height="24" rx="4" fill="var(--m0)" />
		{/each}
		<text x="270" y="70" text-anchor="middle" font-size="15" fill="var(--text)">un solo cifrato contiene l'intera lista</text>
		<text x="270" y="250" text-anchor="middle" font-size="14" fill="var(--secondary)">512 coordinate della query, 2.048 caselle per cifrato</text>
	{/if}
</svg>
