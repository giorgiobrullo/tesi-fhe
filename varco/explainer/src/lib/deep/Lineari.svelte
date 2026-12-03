<script lang="ts">
	let { step }: { step: number } = $props();
	const c1 = [5, 12, 7, 45], c2 = [3, 9, 20, 40], sum = [8, 21, 27, 21], c3 = [9, 27, 60, 56];
	const CX = 200, CW = 60, Y1 = 30, Y2 = 90, YS = 180;
	const X0 = 60, W = 680, LY = 400;
	const X = (v: number) => X0 + (v / 64) * W;
	const U = (v: number) => (v / 64) * W;
		const caption = $derived(
		[
			'due cifrati con la stessa chiave',
			'si sommano colonna per colonna, modulo 64',
			'messaggio 3 = 2 + 1, errore 2 = 1 + 1',
			'moltiplicare per 3: messaggio 3, errore 3'
		][step]
	);
	const mark = $derived(step === 2 ? 50 : step === 3 ? 51 : null);
	let wrapped = $state(false);
	$effect(() => {
		wrapped = false;
		if (step !== 1) return;
		const t = setTimeout(() => (wrapped = true), 2400);
		return () => clearTimeout(t);
	});
</script>

<svg viewBox="0 0 800 480">
	<g font-size="18" class="mono">
		<!-- labels -->
		<text x={CX - 16} y={Y1 + 28} text-anchor="end" font-family="var(--serif)" font-style="italic" fill="var(--text)">c₁</text>
		<text x={CX - 16} y={Y2 + 28} text-anchor="end" font-family="var(--serif)" font-style="italic" fill="var(--text)">c₂</text>
		<text x={CX + 4 * CW + 12} y={Y1 + 27} font-size="13" font-family="var(--sans)" fill="var(--secondary)">m = 2, e = 1</text>
		<text x={CX + 4 * CW + 12} y={Y2 + 27} font-size="13" font-family="var(--sans)" fill="var(--secondary)">m = 1, e = 1</text>
		{#each [0, 1, 2, 3] as i (i)}
			<!-- originals -->
			<g class="anim" style="opacity:{step === 3 ? 0.3 : 1}"><rect x={CX + i * CW} y={Y1} width={CW - 6} height="44" rx="9" fill="var(--panel)" stroke="var(--line)" />
			<text x={CX + i * CW + 27} y={Y1 + 28} text-anchor="middle" fill="var(--text)">{c1[i]}</text></g>
			<rect x={CX + i * CW} y={Y2} width={CW - 6} height="44" rx="9" fill="var(--panel)" stroke={step === 3 ? 'var(--accent)' : 'var(--line)'} />
			<text x={CX + i * CW + 27} y={Y2 + 28} text-anchor="middle" fill="var(--text)">{c2[i]}</text>
			<!-- copies that fall into the sum row, column by column -->
			<g style="transform:translateY({step >= 1 && step <= 2 ? YS - Y1 : 0}px);opacity:{step >= 1 && step <= 2 ? 0 : 1};transition:transform .7s cubic-bezier(.4,.1,.2,1) {step === 1 ? i * 220 : 0}ms,opacity .35s ease {step === 1 ? i * 220 + 650 : 0}ms">
				<rect x={CX + i * CW} y={Y1} width={CW - 6} height="44" rx="9" fill="var(--m0)" />
				<text x={CX + i * CW + 27} y={Y1 + 28} text-anchor="middle" fill="var(--accent)">{c1[i]}</text>
			</g>
			<g style="transform:translateY({step >= 1 && step <= 2 ? YS - Y2 : 0}px);opacity:{step >= 1 && step <= 2 ? 0 : 1};transition:transform .7s cubic-bezier(.4,.1,.2,1) {step === 1 ? i * 220 : 0}ms,opacity .35s ease {step === 1 ? i * 220 + 650 : 0}ms">
				<rect x={CX + i * CW} y={Y2} width={CW - 6} height="44" rx="9" fill="var(--m0)" />
				<text x={CX + i * CW + 27} y={Y2 + 28} text-anchor="middle" fill="var(--accent)">{c2[i]}</text>
			</g>
			<!-- the result row: sum, or 3·c2 -->
			<g class="anim" style="opacity:{step >= 1 ? 1 : 0};transition-delay:{step === 1 ? 600 + i * 220 : 0}ms">
				<rect x={CX + i * CW} y={YS} width={CW - 6} height="44" rx="9" fill="var(--panel)" stroke="var(--accent)" stroke-width="1.5" />
				{#if i < 3}
					<text x={CX + i * CW + 27} y={YS + 28} text-anchor="middle" fill="var(--text)">{step === 3 ? c3[i] : sum[i]}</text>
				{/if}
			</g>
		{/each}
		<!-- last column: 85 wraps to 21 (or 120 to 56) -->
		<text x={CX + 3 * CW + 27} y={YS + 28} text-anchor="middle" fill="var(--danger)" class="anim" style="opacity:{step === 1 && !wrapped ? 1 : 0};transition-delay:{step === 1 && !wrapped ? 1350 : 0}ms">85</text>
		<text x={CX + 3 * CW + 27} y={YS + 28} text-anchor="middle" fill="var(--text)" class="anim" style="opacity:{step >= 2 || wrapped ? 1 : 0}">{step === 3 ? c3[3] : sum[3]}</text>
		<text x={CX + 4 * CW + 12} y={YS + 27} font-size="13" font-family="var(--sans)" fill="var(--secondary)" class="anim" style="opacity:{step >= 1 ? 1 : 0};transition-delay:{step === 1 ? 1500 : 0}ms">{step === 3 ? '120 − 64 = 56' : '85 − 64 = 21'}</text>
		<text x={CX - 16} y={YS + 28} text-anchor="end" font-family="var(--serif)" font-style="italic" fill="var(--text)" class="anim" style="opacity:{step >= 1 ? 1 : 0}">{step === 3 ? '3·c₂' : 'c₁+c₂'}</text>
	</g>
	<line x1={CX} y1={YS - 12} x2={CX + 4 * CW - 6} y2={YS - 12} stroke="var(--secondary)" class="anim" style="opacity:{step >= 1 ? 1 : 0}" />
	<text x="400" y="270" text-anchor="middle" font-size="16" class="mono anim" fill="var(--text)" style="opacity:{step >= 2 ? 1 : 0};transition-delay:{step === 2 ? 200 : 0}ms">
		{step === 3 ? 'φ = 56 − ⟨(9,27,60),s⟩ = 56 − 69 ≡ 51 = 48 + 3' : 'φ = 21 − ⟨(8,21,27),s⟩ = 21 − 35 ≡ 50 = 48 + 2'}
	</text>
	<!-- line with codes -->
	{#each [0, 1, 2, 3] as m (m)}
		<g class="anim" style="opacity:{step >= 2 ? 1 : 0};transition-delay:{step === 2 ? 400 : 0}ms">
			{#if m === 0}<rect x={X(0)} y={LY - 16} width={U(8)} height="32" fill="var(--m0)" opacity=".8" /><rect x={X(56)} y={LY - 16} width={U(8)} height="32" fill="var(--m0)" opacity=".8" />{:else}<rect x={X(16 * m - 8)} y={LY - 16} width={U(16)} height="32" fill="var(--m{m})" opacity=".8" />{/if}
			<text x={X(16 * m)} y={LY + 40} text-anchor="middle" font-size="13" class="mono" fill="var(--text)">{16 * m}</text>
			<text x={X(16 * m)} y={LY + 58} text-anchor="middle" font-size="12" fill="var(--secondary)">m = {m}</text>
		</g>
	{/each}
	<line x1={X0} y1={LY} x2={X0 + W} y2={LY} stroke="var(--secondary)" class="anim" style="opacity:{step >= 2 ? 1 : 0}" />
	<text x={X0 + W} y={LY + 40} text-anchor="middle" font-size="13" class="mono anim" fill="var(--secondary)" style="opacity:{step >= 2 ? 1 : 0}">64 = 0</text>
	<g class="anim" style="transform:translate({X(mark ?? 48)}px,{LY}px);opacity:{mark === null ? 0 : 1};transition-delay:{step === 2 ? 800 : 0}ms">
		<line x1="0" y1="-16" x2="0" y2="-48" stroke="var(--accent)" stroke-width="2.5" />
		<circle r="6.5" fill="var(--accent)" />
		<text y="-56" text-anchor="middle" font-size="15" font-weight="600" class="mono" fill="var(--accent)">φ = {mark}</text>
	</g>
</svg>
