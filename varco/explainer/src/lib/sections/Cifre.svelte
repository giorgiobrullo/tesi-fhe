<script lang="ts">
	import { fade } from 'svelte/transition';
	let { step }: { step: number } = $props();
	let left = $state(459), right = $state(470);
	$effect(() => {
		if (step !== 3) { left = 459; right = 470; }
	});
	const clamp = (n: number) => Math.max(0, Math.min(4095, Math.round(Number(n) || 0)));
	const dig = (n: number) => [(clamp(n) >> 8) & 15, (clamp(n) >> 4) & 15, clamp(n) & 15];
	const a = $derived(dig(left)), b = $derived(dig(right));
	const sign = (x: number) => (x > 0 ? '+1' : x < 0 ? '−1' : '0');
	const signs = $derived(a.map((d, i) => Math.sign(d - b[i])));
	const sum = $derived(4 * signs[0] + 2 * signs[1] + signs[2] - 0.5);
	const first = $derived(signs.findIndex((x) => x !== 0));
	const fmt = (x: number) => (x < 0 ? '−' : '') + String(Math.abs(x)).replace('.', ',');
	const term = (w: number, x: number) => `${w}·${x < 0 ? '(−1)' : x > 0 ? '(+1)' : '0'}`;
	const BX = 150, BW = 92;
</script>

<svg viewBox="0 0 540 420">
	<text x="70" y="88" text-anchor="middle" font-size="26" font-weight="700" class="mono" fill="var(--text)">{clamp(left)}</text>
	<text x="70" y="108" text-anchor="middle" font-size="12" fill="var(--secondary)">score</text>
	{#each a as d, i (i)}
		<g class="anim" style="opacity:1">
			<rect x={BX + i * BW} y="50" width={BW - 12} height="64" rx="12" fill={step === 1 && i === 0 ? 'var(--m0)' : 'var(--panel)'} stroke={step >= 3 && i === first ? 'var(--accent)' : 'var(--line)'} stroke-width={step >= 3 && i === first ? 2.5 : 1} />
			<text x={BX + i * BW + (BW - 12) / 2} y="92" text-anchor="middle" font-size="26" class="mono" fill="var(--text)">{d}</text>
			<text x={BX + i * BW + (BW - 12) / 2} y="34" text-anchor="middle" font-size="12" fill="var(--secondary)">{['×256', '×16', '×1'][i]}</text>
		</g>
	{/each}
	{#if step === 1}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<text x={BX + (BW - 12) / 2} y="142" text-anchor="middle" font-size="14" fill="var(--accent)" class="a-fade" style="--d:200ms">pesa di più</text>
		<text x={BX + BW + (BW - 12) / 2} y="142" text-anchor="middle" font-size="14" fill="var(--secondary)" class="a-fade" style="--d:400ms">poi questa</text>
		<text x={BX + 2 * BW + (BW - 12) / 2} y="142" text-anchor="middle" font-size="14" fill="var(--secondary)" class="a-fade" style="--d:600ms">poi questa</text>
	</g>
	{/if}
	{#if step >= 2}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<text x="70" y="182" text-anchor="middle" font-size="26" font-weight="700" class="mono a-appear" fill="var(--text)">{clamp(right)}</text>
		{#each b as d, i (i)}
			<g class="a-appear" style="--d:{150 + i * 150}ms">
			<rect x={BX + i * BW} y="144" width={BW - 12} height="64" rx="12" fill="var(--panel)" stroke={step >= 3 && i === first ? 'var(--accent)' : 'var(--line)'} stroke-width={step >= 3 && i === first ? 2.5 : 1} />
			<text x={BX + i * BW + (BW - 12) / 2} y="186" text-anchor="middle" font-size="26" class="mono" fill="var(--text)">{d}</text>
			</g>
			<g class="a-pop" style="--d:{800 + i * 250}ms">
				<text x={BX + i * BW + (BW - 12) / 2} y="242" text-anchor="middle" font-size="18" class="mono" fill={signs[i] === 0 ? 'var(--secondary)' : 'var(--accent)'}>{sign(signs[i])}</text>
				<text x={BX + i * BW + (BW - 12) / 2} y="262" text-anchor="middle" font-size="11" fill="var(--secondary)">peso {[4, 2, 1][i]}</text>
			</g>
		{/each}
	</g>
	{/if}
	{#if step >= 3}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<text x="290" y="306" text-anchor="middle" font-size="17" class="mono a-fade" fill="var(--text)">{term(4, signs[0])} + {term(2, signs[1])} + {term(1, signs[2])} − ½ = {fmt(sum)}</text>
		<text x="290" y="336" text-anchor="middle" font-size="15" font-weight="600" fill="var(--success)" class="a-fade" style="--d:600ms">{sum < 0 ? `negativo: vince ${clamp(left)}` : `positivo: vince ${clamp(right)}`}, {first < 0 ? 'a parità vince il sinistro' : `decide la ${['prima', 'seconda', 'terza'][first]} cifra`}</text>
		<foreignObject x="150" y="352" width="300" height="56">
			<div class="try">
				<label>sinistro <input type="number" min="0" max="4095" bind:value={left} /></label>
				<label>destro <input type="number" min="0" max="4095" bind:value={right} /></label>
			</div>
		</foreignObject>
	</g>
	{/if}
	<defs><marker id="ar" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="var(--accent)" /></marker></defs>
</svg>

<style>
	.try{display:flex;gap:12px;font:500 13px var(--sans);color:var(--secondary)}
	.try label{display:grid;gap:4px}
	.try input{width:120px;font:500 16px var(--mono);padding:6px 8px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--text)}
</style>
