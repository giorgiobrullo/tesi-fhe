<script lang="ts">
	import { fade } from 'svelte/transition';
	let { step }: { step: number } = $props();
	// order of the chapter: why polynomials, a list, a GLWE ciphertext, the dot product, the rotating list
	const view = $derived(['why', 'list', 'glwe', 'dot', 'shift'][step] ?? 'list');
	const sh = $derived(view === 'shift');
	const W = 96, X0 = 208, Y = 150;
	const slot = (i: number) => (sh ? (i + 1) % 4 : i);
	const lab = (i: number) => (sh && i === 3 ? '−t₃' : ['t₀', 't₁', 't₂', 't₃'][i]);
	const rows = [
		{ k: 'A·S', v: ['17', '40', '3', '58'], c: 'var(--secondary)' },
		{ k: 'ΔM', v: ['32', '0', '48', '16'], c: 'var(--accent)' },
		{ k: 'E', v: ['1', '−1', '0', '2'], c: 'var(--danger)' },
		{ k: 'B', v: ['50', '39', '51', '12'], c: 'var(--text)' }
	];
	// dot product: the four cross terms, then the two terms in X merge into one coefficient
	// g = (1, 3) written backwards is 3 + X, so the reversal is visible
	const terms = [
		{ t: '2·3', to: 0, x: 210 },
		{ t: '2·1 X', to: 1, x: 330 },
		{ t: '(−1)·3 X', to: 1, x: 470 },
		{ t: '(−1)·1 X²', to: 2, x: 620 }
	];
	const RX = (k: number) => 280 + k * 120;
</script>

<svg viewBox="0 0 800 480">
	{#if view === 'why'}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<g class="appear">
			<rect x="60" y="70" width="320" height="250" rx="18" fill="var(--panel)" stroke="var(--line)" />
			<text x="220" y="110" text-anchor="middle" font-size="17" font-weight="600" fill="var(--text)">1. la query ha 512 numeri</text>
			{#each Array(32) as _, k (k)}<rect x={92 + (k % 8) * 33} y={134 + Math.floor(k / 8) * 30} width="26" height="22" rx="4" fill="var(--m0)" />{/each}
			<text x="220" y="282" text-anchor="middle" font-size="14" fill="var(--secondary)">vanno cifrati e moltiplicati</text>
			<text x="220" y="302" text-anchor="middle" font-size="14" fill="var(--secondary)">tutti insieme, non uno a uno</text>
		</g>
		<g class="appear" style="animation-delay:500ms">
			<rect x="420" y="70" width="320" height="250" rx="18" fill="var(--panel)" stroke="var(--line)" />
			<text x="580" y="110" text-anchor="middle" font-size="17" font-weight="600" fill="var(--text)">2. confrontare vuole una tabella</text>
			<circle cx="580" cy="190" r="52" fill="none" stroke="var(--secondary)" stroke-width="2" stroke-dasharray="6 5" />
			<path d="M626 166 a52 52 0 0 1 4 44" fill="none" stroke="var(--accent)" stroke-width="3" marker-end="url(#gl-ar2)" />
			<polygon points="580,132 573,122 587,122" fill="var(--accent)" />
			<text x="580" y="282" text-anchor="middle" font-size="14" fill="var(--secondary)">da far girare senza sapere</text>
			<text x="580" y="302" text-anchor="middle" font-size="14" fill="var(--secondary)">di quanto</text>
		</g>
		<text x="400" y="380" text-anchor="middle" font-size="17" fill="var(--accent)" class="appear" style="animation-delay:1000ms">la soluzione a entrambi: i polinomi</text>
		<defs><marker id="gl-ar2" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="var(--accent)" /></marker></defs>
	</g>
	{:else if view === 'list' || view === 'shift'}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<text x="400" y="70" text-anchor="middle" font-size="18" fill="var(--text)">
			{#if !sh}P(X) = t₀ + t₁X + t₂X² + t₃X³{:else}X · P(X) = −t₃ + t₀X + t₁X² + t₂X³{/if}
		</text>
		{#each [0, 1, 2, 3] as k (k)}
			<rect x={X0 + k * W} y={Y} width={W - 12} height="76" rx="12" fill="var(--subtle)" class="a-fade" style="--d:{k * 120}ms" />
			<text x={X0 + k * W + (W - 12) / 2} y={Y + 104} text-anchor="middle" font-size="14" class="mono" fill="var(--secondary)">{['1', 'X', 'X²', 'X³'][k]}</text>
		{/each}
		{#each [0, 1, 2, 3] as i (i)}
			<!-- the last item goes over the top when it wraps, so the move reads as a rotation -->
			<g style="transform:translate({X0 + slot(i) * W}px,{Y}px);transition:transform .9s cubic-bezier(.4,.1,.2,1)">
				<g class="a-fade" style="--d:{200 + i * 120}ms">
				<g>
					<rect width={W - 12} height="76" rx="12" fill={sh && i === 3 ? 'var(--m2)' : 'var(--panel)'} stroke={sh && i === 3 ? 'var(--warning)' : 'var(--accent)'} stroke-width="1.5" class="anim" />
					<text x={(W - 12) / 2} y="47" text-anchor="middle" font-size="24" class="mono" fill="var(--text)">{lab(i)}</text>
				</g>
				</g>
			</g>
		{/each}
		<path d="M{X0 + 3 * W + 42} {Y - 8} C{X0 + 3 * W + 42} {Y - 70} {X0 + 42} {Y - 70} {X0 + 42} {Y - 8}" fill="none" stroke="var(--warning)" stroke-width="2" stroke-dasharray="6 5" marker-end="url(#gl-ar)" class="anim" style="opacity:{sh ? 1 : 0}" />
		<text x="400" y="330" text-anchor="middle" font-size="16" fill="var(--warning)" class="anim" style="opacity:{sh ? 1 : 0}">t₃X⁴ = −t₃, perché qui X⁴ = −1</text>
		<text x="400" y="400" text-anchor="middle" font-size="15" fill="var(--accent)" class="anim" style="opacity:{sh ? 1 : 0};transition-delay:{sh ? 900 : 0}ms">è la ruota del bootstrapping</text>
	</g>
	{:else if view === 'glwe'}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<text x="400" y="50" text-anchor="middle" font-size="18" fill="var(--text)">un cifrato GLWE: B = A·S + ΔM + E, coefficiente per coefficiente</text>
		{#each rows as r, j (r.k)}
			<g class="appear" style="animation-delay:{j * 380}ms">
				<text x="190" y={118 + j * 70} text-anchor="end" font-size="19" font-family="var(--serif)" font-style="italic" fill={r.c}>{r.k}</text>
				{#each r.v as v, i (i)}
					<rect x={210 + i * 96} y={90 + j * 70} width="84" height="48" rx="10" fill={j === 3 ? 'var(--m0)' : 'var(--panel)'} stroke="var(--line)" />
					<text x={252 + i * 96} y={120 + j * 70} text-anchor="middle" font-size="17" class="mono" fill={r.c}>{v}</text>
				{/each}
				{#if j < 3}<text x="604" y={150 + j * 70} font-size="20" fill="var(--secondary)">{j === 2 ? '=' : '+'}</text>{/if}
			</g>
		{/each}
		<rect x="494" y="84" width="92" height="270" rx="12" fill="none" stroke="var(--accent)" stroke-width="2" class="a-fade" style="--d:1600ms" />
		<text x="540" y="380" text-anchor="middle" font-size="15" class="mono a-fade" fill="var(--accent)" style="--d:1800ms">58 + 16 + 2 = 76 ≡ 12</text>
</g>
	{:else}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<text x="400" y="44" text-anchor="middle" font-size="16" fill="var(--secondary)">query q = (2, −1) diventa 2 − X</text>
		<text x="400" y="70" text-anchor="middle" font-size="16" fill="var(--secondary)">riferimento g = (1, 3), scritto al contrario, diventa 3 + X</text>
		<text x="400" y="122" text-anchor="middle" font-size="28" class="mono" fill="var(--text)">(2 − X) · (3 + X)</text>
		{#each terms as tm, k (k)}
			<g class="term" style="--dx:{RX(tm.to) - tm.x}px;animation-delay:{k * 300}ms">
				<rect x={tm.x - 56} y="150" width="112" height="40" rx="9" fill="var(--panel)" stroke={tm.to === 1 ? 'var(--accent)' : 'var(--line)'} />
				<text x={tm.x} y="176" text-anchor="middle" font-size="16" class="mono" fill="var(--text)">{tm.t}</text>
			</g>
		{/each}
		{#each [0, 1, 2] as k (k)}
			<g class="appear" style="animation-delay:{2200 + k * 150}ms">
				<rect x={RX(k) - 50} y="250" width="100" height="62" rx="12" fill={k === 1 ? 'var(--m0)' : 'var(--subtle)'} stroke={k === 1 ? 'var(--accent)' : 'none'} stroke-width="2" />
				<text x={RX(k)} y="290" text-anchor="middle" font-size="26" class="mono" fill={k === 1 ? 'var(--accent)' : 'var(--text)'}>{['6', '−1', '−1'][k]}</text>
				<text x={RX(k)} y="336" text-anchor="middle" font-size="14" class="mono" fill="var(--secondary)">{['1', 'X', 'X²'][k]}</text>
			</g>
		{/each}
		<text x="400" y="390" text-anchor="middle" font-size="17" fill="var(--accent)" class="appear" style="animation-delay:2700ms">coefficiente di X: 2·1 + (−1)·3 = −1 = ⟨q,g⟩</text>
		<text x="400" y="420" text-anchor="middle" font-size="14" fill="var(--secondary)" class="appear" style="animation-delay:2900ms">con 512 coordinate finisce nel coefficiente di X⁵¹¹</text>
	</g>
	{/if}
	<defs><marker id="gl-ar" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="var(--warning)" /></marker></defs>
</svg>

<style>
	.appear{opacity:0;animation:appear .6s ease forwards}
	@keyframes appear{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
	.term{opacity:0;animation:term 2.2s cubic-bezier(.4,.1,.2,1) forwards}
	@keyframes term{0%{opacity:0;transform:translate(0,-8px)}25%{opacity:1;transform:none}60%{opacity:1;transform:none}100%{opacity:0;transform:translate(var(--dx),96px)}}
	@media (prefers-reduced-motion:reduce){.appear,.term{animation:none;opacity:1}}
</style>
