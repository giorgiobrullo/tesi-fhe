<script lang="ts">
	import { fade } from 'svelte/transition';
	let { step }: { step: number } = $props();
	const bars = [
		{ k: 'in chiaro, Mac', v: 0.000021, t: '21 µs' },
		{ k: 'cifrato, Apple M4 Max', v: 1.9, t: '≈ 1,9 s' },
		{ k: 'cifrato, server con 4 core', v: 18.6, t: '≈ 18,6 s' }
	];
	const X0 = 210, W = 230, MAXS = 20;
	const rows = ['la foto', 'i numeri del volto', 'gli score', 'chi ha vinto', 'la risposta'];
</script>

<svg viewBox="0 0 540 340">
	{#if step === 0}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		{#each [0, 1, 2] as i (i)}
			<g transform="translate({120 + i * 110} 90)"><g class="a-pop" style="--d:{i * 250}ms">
				<rect width="80" height="80" rx="14" fill="var(--panel)" stroke="var(--success)" stroke-width="1.5" />
				<rect x="27" y="38" width="26" height="22" rx="4" fill="none" stroke="var(--success)" stroke-width="2" />
				<path d="M32 38v-7a8 8 0 0 1 16 0v7" fill="none" stroke="var(--success)" stroke-width="2" />
				<text x="40" y="104" text-anchor="middle" font-size="13" fill="var(--secondary)">cifra {i + 1}</text>
				<text x="40" y="128" text-anchor="middle" font-size="18" font-weight="600" class="mono a-fade" fill="var(--accent)" style="--d:{1200 + i * 150}ms">{[4, 0, 0][i]}</text>
			</g></g>
		{/each}
		<text x="270" y="262" text-anchor="middle" font-size="15" fill="var(--secondary)" class="a-fade" style="--d:1600ms">4 + 0·15 + 0·225 = 4</text>
		<text x="270" y="296" text-anchor="middle" font-size="22" font-weight="700" class="mono a-appear" fill="var(--accent)" style="--d:1500ms">ID 4 → Anna</text>
	</g>
	{:else if step === 1}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		{#each bars as b, i (b.k)}
			{@const y = 80 + i * 70}
			<text x={X0 - 14} y={y + 6} text-anchor="end" font-size="13" fill="var(--text)">{b.k}</text>
			<rect x={X0} y={y - 13} width={Math.max(2, (b.v / MAXS) * W)} height="26" rx="5" fill={i === 0 ? 'var(--secondary)' : 'var(--accent)'} class="a-grow" style="--d:{i * 350}ms" />
			<text x={X0 + Math.max(2, (b.v / MAXS) * W) + 10} y={y + 6} font-size="14" class="mono a-fade" fill="var(--text)" style="--d:{i * 350 + 800}ms">{b.t}</text>
		{/each}
		<text x="270" y="300" text-anchor="middle" font-size="14" fill="var(--secondary)">con 120 iscritti</text>
	</g>
	{:else}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<text x="270" y="50" text-anchor="middle" font-size="17" font-weight="600" fill="var(--text)">il server non ha mai visto</text>
		{#each rows as r, i (r)}
			<g class="a-appear" style="--d:{i * 220}ms">
			<text x="200" y={98 + i * 42} text-anchor="end" font-size="15" fill="var(--text)">{r}</text>
			<g transform="translate(228 {83 + i * 42})" fill="none" stroke="var(--secondary)" stroke-width="2" stroke-linecap="round"><path d="M2 10c4-6 8-8 11-8s7 2 11 8c-4 6-8 8-11 8s-7-2-11-8z" /><circle cx="13" cy="10" r="3" /><path d="M3 19L23 1" stroke="var(--danger)" /></g>
			
			</g>
		{/each}
	</g>
	{/if}
</svg>
