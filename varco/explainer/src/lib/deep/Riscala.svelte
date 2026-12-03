<script lang="ts">
	import { Tween } from 'svelte/motion';
	import { cubicOut } from 'svelte/easing';
	import BootSteps from './BootSteps.svelte';
	let { step }: { step: number } = $props();
	// 0 the ciphertext, 1 two scales, 2 divide by two, 3 the address, 4 the 64 bits of the prototype, 5 drift
	const half = $derived(step >= 2);
	const rulers = $derived(step !== 4);
	const opts = { duration: 1100, easing: cubicOut };
	const a1 = new Tween(10, opts), a2 = new Tween(6, opts), bb = new Tween(28, opts);
	$effect(() => {
		a1.target = half ? 5 : 10;
		a2.target = half ? 3 : 6;
		bb.target = half ? 14 : 28;
	});
	const fmt = (v: number) => (Math.round(v * 10) / 10).toString().replace('.', ',');
	// both rulers span the same width: the quadrant in units of 64, the wheel in 32 slots
	const X0 = 60, W = 680, T = 196, B = 306;
	const XU = (v: number) => X0 + (v / 64) * W; // quadrant units
	const XC = (v: number) => X0 + (v / 32) * W; // wheel slots
	const codes = [0, 1, 2, 3];
	// 64-bit view of the prototype: padding, message, room for noise, discarded part
	const BX = 60, KC = 38, BY = 236, DX = BX + 12 * 38 + 46;
</script>

<svg viewBox="0 0 800 560">
	<defs>
		<pattern id="rs-pad" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" stroke="var(--secondary)" stroke-opacity=".35" stroke-width="2" /></pattern>
	</defs>
	<!-- the ciphertext: mask, body, key -->
	<g font-size="18" class="mono">
		<text x="154" y="48" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">a</text>
		<text x="148" y="31" text-anchor="middle" font-size="18" font-family="var(--serif)" fill="var(--text)" class="anim" style="opacity:{half ? 1 : 0}">~</text>
		<rect x="170" y="20" width="64" height="44" rx="9" fill="var(--panel)" stroke={half ? 'var(--accent)' : 'var(--line)'} class="anim" />
		<text x="202" y="48" text-anchor="middle" fill="var(--text)">{fmt(a1.current)}</text>
		<rect x="240" y="20" width="64" height="44" rx="9" fill="var(--panel)" stroke={half ? 'var(--accent)' : 'var(--line)'} class="anim" />
		<text x="272" y="48" text-anchor="middle" fill="var(--text)">{fmt(a2.current)}</text>
		<text x="154" y="106" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">b</text>
		<text x="148" y="89" text-anchor="middle" font-size="18" font-family="var(--serif)" fill="var(--text)" class="anim" style="opacity:{half ? 1 : 0}">~</text>
		<rect x="170" y="78" width="64" height="44" rx="9" fill="var(--panel)" stroke={half ? 'var(--accent)' : 'var(--line)'} class="anim" />
		<text x="202" y="106" text-anchor="middle" fill="var(--text)">{fmt(bb.current)}</text>
		<text x="320" y="48" font-size="14" font-family="var(--sans)" fill="var(--secondary)">{half ? 'ã = a ÷ 2' : 'maschera'}</text>
		<text x="246" y="105" font-size="14" font-family="var(--sans)" fill="var(--secondary)">{half ? 'b̃ = b ÷ 2' : 'b = ⟨a,s⟩ + Δm + e = 10 + 16 + 2'}</text>
		<text x="584" y="48" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">s</text>
		<rect x="600" y="20" width="54" height="44" rx="9" fill="var(--m3)" /><text x="627" y="48" text-anchor="middle" fill="var(--text)">1</text>
		<rect x="660" y="20" width="54" height="44" rx="9" fill="var(--m3)" /><text x="687" y="48" text-anchor="middle" fill="var(--text)">0</text>
		<text x="657" y="90" text-anchor="middle" font-size="12" font-family="var(--sans)" fill="var(--secondary)">segreta, solo sul telefono</text>
	</g>

	<!-- two rulers of the same length: a point keeps its place, only the unit changes -->
	<g class="anim" style="opacity:{rulers ? 1 : 0}">
		<text x={XU(64)} y={T + 52} text-anchor="end" font-size="13" font-weight="600" fill="var(--text)">quadrante del cifrato, Q = 64</text>
		{#each codes as m (m)}
			<rect x={XU(8 * m - 4)} y={T - 12} width={XU(8) - XU(0)} height="24" fill="var(--m{m})" opacity=".8" />
			<text x={XU(8 * m)} y={T + 32} text-anchor="middle" font-size="13" class="mono" fill="var(--text)">{8 * m}</text>
		{/each}
		<rect x={XU(32)} y={T - 12} width={XU(64) - XU(32)} height="24" fill="url(#rs-pad)" />
		<text x={XU(48)} y={T - 20} text-anchor="middle" font-size="12" fill="var(--secondary)">padding</text>
		<line x1={X0} y1={T} x2={XU(64)} y2={T} stroke="var(--secondary)" />
		<text x={XU(32)} y={T + 32} text-anchor="middle" font-size="13" class="mono" fill="var(--secondary)">32</text>
		<text x={XU(64)} y={T + 32} text-anchor="middle" font-size="13" class="mono" fill="var(--secondary)">64</text>
		<g style="transform:translate({XU(18)}px,{T}px)">
			<line x1="0" y1="-12" x2="0" y2="-40" stroke="var(--accent)" stroke-width="2.5" />
			<circle r="6" fill="var(--accent)" />
			<text y="-46" text-anchor="middle" font-size="14" font-weight="600" class="mono" fill="var(--accent)">fase 18 = 16 + 2</text>
		</g>

		<g class="anim" style="opacity:{step >= 1 ? 1 : 0}">
			{#each [0, 16] as u (u)}
				<line x1={XU(u)} y1={T + 42} x2={XU(u)} y2={B - 16} stroke="var(--line)" stroke-dasharray="3 4" />
			{/each}
			<text x={XC(32)} y={B + 52} text-anchor="end" font-size="13" font-weight="600" fill="var(--text)">ruota del bootstrapping, 2L = 32 caselle</text>
			{#each codes as m (m)}
				<rect x={XC(4 * m - 2)} y={B - 12} width={XC(4) - XC(0)} height="24" fill="var(--m{m})" opacity=".8" stroke={step === 3 && m === 2 ? 'var(--accent)' : 'none'} stroke-width="2" class="anim" />
				<text x={XC(4 * m)} y={B + 32} text-anchor="middle" font-size="13" class="mono" fill="var(--text)">{4 * m}</text>
			{/each}
			<rect x={XC(16)} y={B - 12} width={XC(32) - XC(16)} height="24" fill="url(#rs-pad)" />
			<line x1={X0} y1={B} x2={XC(32)} y2={B} stroke="var(--secondary)" />
			{#each Array.from({ length: 33 }, (_, i) => i) as i (i)}
				<line x1={XC(i)} y1={B - 4} x2={XC(i)} y2={B + 4} stroke="var(--secondary)" stroke-width="1" />
			{/each}
			<text x={XC(16)} y={B + 32} text-anchor="middle" font-size="13" class="mono" fill="var(--secondary)">16</text>
			<text x={XC(32)} y={B + 32} text-anchor="middle" font-size="13" class="mono" fill="var(--secondary)">32</text>
			<text x={XU(48)} y={B - 20} text-anchor="middle" font-size="12" fill="var(--secondary)">un giro = 32 caselle = 64 unità</text>
		</g>
		<g class="anim" style="opacity:{step >= 2 ? 1 : 0};transform:translate({XC(9)}px,{B}px)">
			<line x1="0" y1="-12" x2="0" y2="-40" stroke="var(--accent)" stroke-width="2.5" />
			<circle r="6" fill="var(--accent)" />
			<text x="12" y="-30" font-size="14" font-weight="600" class="mono" fill="var(--accent)">{step >= 3 ? 'indirizzo 9 = 8 + 1' : '18 ÷ 2 = 9'}</text>
		</g>
	</g>

	<!-- prototype: the 12 kept bits drawn large, the 52 discarded ones compressed -->
	<g class="anim" style="opacity:{step === 4 ? 1 : 0}">
		<text x={BX} y={BY - 50} font-size="13" font-weight="600" fill="var(--text)">la fase nel prototipo: 64 bit, dal più alto</text>
		{#each Array.from({ length: 12 }, (_, i) => i) as i (i)}
			<rect x={BX + i * KC} y={BY} width={KC} height="40" fill={i === 0 ? 'url(#rs-pad)' : i < 5 ? 'var(--m2)' : 'color-mix(in srgb, var(--accent) 14%, var(--panel))'} stroke="var(--background)" stroke-width="2" />
		{/each}
		<rect x={BX} y={BY} width={12 * KC} height="40" fill="none" stroke="var(--line)" />
		<rect x={DX} y={BY} width={740 - DX} height="40" fill="color-mix(in srgb, var(--secondary) 16%, transparent)" />
		<path d="M{DX - 14} {BY - 4} l8 12 l-8 12 l8 12 l-8 12" fill="none" stroke="var(--secondary)" stroke-width="1.5" />
		<line x1={BX + 12 * KC + 4} y1={BY - 30} x2={BX + 12 * KC + 4} y2={BY + 56} stroke="var(--accent)" stroke-width="2.5" />
		<text x={BX + 12 * KC - 4} y={BY - 12} text-anchor="end" font-size="13" font-weight="600" fill="var(--accent)">si tiene: 12 bit</text>
		<text x={BX + 12 * KC + 12} y={BY - 12} font-size="13" font-weight="600" fill="var(--accent)">÷ 2⁵²</text>
		<text x={BX + 0.5 * KC} y={BY + 62} text-anchor="middle" font-size="12" fill="var(--secondary)">padding</text>
		<text x={BX + 3 * KC} y={BY + 62} text-anchor="middle" font-size="12" font-weight="600" fill="var(--text)">messaggio</text>
		<text x={BX + 3 * KC} y={BY + 78} text-anchor="middle" font-size="11" fill="var(--secondary)">4 bit</text>
		<text x={BX + 8.5 * KC} y={BY + 62} text-anchor="middle" font-size="12" font-weight="600" fill="var(--text)">spazio per il rumore</text>
		<text x={BX + 8.5 * KC} y={BY + 78} text-anchor="middle" font-size="11" fill="var(--secondary)">7 bit, ±64 caselle</text>
		<text x={(DX + 740) / 2} y={BY + 62} text-anchor="middle" font-size="12" font-weight="600" fill="var(--text)">si scarta: 52 bit</text>
		<text x={(DX + 740) / 2} y={BY + 78} text-anchor="middle" font-size="11" fill="var(--secondary)">meno di una casella</text>
	</g>

	<text x="400" y="430" text-anchor="middle" font-size="16" class="mono anim" fill="var(--text)" style="opacity:{step === 3 ? 1 : 0}">b̃ − ⟨ã,s⟩ = 14 − 5 = 9: codifica 16 → 8, errore 2 → 1</text>
	<text x="400" y="430" text-anchor="middle" font-size="16" class="mono anim" fill="var(--text)" style="opacity:{step === 4 ? 1 : 0}">Δ = 2⁵⁹ → due messaggi distano 2⁵⁹ ÷ 2⁵² = 128 caselle</text>
	<g class="anim" style="opacity:{step === 5 ? 1 : 0}">
		<text x="400" y="416" text-anchor="middle" font-size="16" class="mono" fill="var(--text)">se a₁ fosse 11: 11 ÷ 2 = 5,5 → 6</text>
		<text x="400" y="442" text-anchor="middle" font-size="14" fill="var(--secondary)">al più mezza casella per coefficiente, sommata su n = 859: il drift</text>
	</g>
	<BootSteps x={85} y={480} active={0} />
</svg>
