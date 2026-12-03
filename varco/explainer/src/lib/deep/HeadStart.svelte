<script lang="ts">
	let { step }: { step: number } = $props();
	const bits = '000111001011'.split('');
	const X0 = 170, BW = 46, BY = 80;
	const group = (i: number) => Math.floor(i / 4);
	const bx = (i: number) => X0 + i * BW + group(i) * 18;
	// digit boxes
	const DX = (g: number) => 260 + g * 140, DY = 210;
	// where each bit goes: the top nibble falls into the first digit at step 1;
	// at step 2 the remaining bits slide up and left ("salgono in cima") before the second read
	const bitT = (i: number) => {
		if (group(i) === 0 && step >= 1) return { x: DX(0) + 55 - (bx(i) + 20), y: DY + 40 - (BY + 27), o: 0 };
		if (group(i) >= 1 && step >= 2) return { x: -(4 * BW + 18), y: 0, o: 0 };
		return { x: 0, y: 0, o: 1 };
	};
	let carried = $state(false);
	$effect(() => {
		carried = false;
		if (step < 3) return;
		const t = setTimeout(() => (carried = true), 1300);
		return () => clearTimeout(t);
	});
	const d0 = $derived(step >= 1 ? '1' : '');
	const d1 = $derived(step >= 3 && carried ? '12' : step >= 2 ? '11' : '');
	const d2 = $derived(step >= 3 && carried ? '11' : step >= 2 ? '27' : '');
	const line = $derived(
		[
			'un PBS distingue 16 valori: servono tre cifre da 4 bit',
			'primo PBS: legge i bit alti, cifra 1 (o 0, mai 2)',
			'secondo PBS su 5 bit: legge 11; la cifra bassa è 459 − 256 − 176 = 27',
			'normalizzazione: 27 = 16 + 11, riporto 1 alla cifra centrale'
		][step]
	);
</script>

<svg viewBox="0 0 900 520">
	<text x="450" y="46" text-anchor="middle" font-size="17" fill="var(--text)">score 459 = 0001 1100 1011 in binario, 12 bit</text>
	{#each bits as b, i (i)}
		{@const t = bitT(i)}
		<g style="transform:translate({t.x}px,{t.y}px);opacity:{t.o};transition:transform .9s cubic-bezier(.4,.1,.2,1) {i * 40}ms,opacity .5s ease {t.o === 0 ? 700 + i * 40 : 0}ms">
			<rect x={bx(i)} y={BY} width={BW - 6} height="54" rx="8" fill={group(i) === 0 ? 'var(--m0)' : group(i) === 1 ? 'var(--m1)' : 'var(--m2)'} stroke="var(--line)" />
			<text x={bx(i) + (BW - 6) / 2} y={BY + 34} text-anchor="middle" font-size="20" class="mono" fill="var(--text)">{b}</text>
		</g>
	{/each}
	{#each [0, 1, 2] as g (g)}
		<rect x={DX(g)} y={DY} width="110" height="80" rx="14" fill="var(--panel)" stroke={d2 === '27' && g === 2 ? 'var(--danger)' : carried && g > 0 ? 'var(--success)' : 'var(--line)'} stroke-width="1.5" class="anim" />
		<text x={DX(g) + 55} y={DY + 104} text-anchor="middle" font-size="13" fill="var(--secondary)">{['×256', '×16', '×1'][g]}</text>
	{/each}
	<text x={DX(0) + 55} y={DY + 52} text-anchor="middle" font-size="30" class="mono anim" fill="var(--text)" style="opacity:{d0 ? 1 : 0};transition-delay:{step === 1 ? 900 : 0}ms">{d0}</text>
	<text x={DX(1) + 55} y={DY + 52} text-anchor="middle" font-size="30" class="mono anim" fill="var(--text)" style="opacity:{d1 ? 1 : 0};transition-delay:{step === 2 ? 1000 : 0}ms">{d1}</text>
	<text x={DX(2) + 55} y={DY + 52} text-anchor="middle" font-size="30" class="mono anim" fill={d2 === '27' ? 'var(--danger)' : 'var(--text)'} style="opacity:{d2 ? 1 : 0};transition-delay:{step === 2 ? 1500 : 0}ms">{d2}</text>
	<!-- the carry travels from the low digit to the middle one -->
	<g style="transform:translateX({step >= 3 ? -140 : 0}px);opacity:{step === 3 && !carried ? 1 : 0};transition:transform 1s cubic-bezier(.4,.1,.2,1) 300ms,opacity .3s ease">
		<circle cx={DX(2) + 55} cy={DY - 20} r="15" fill="var(--success)" />
		<text x={DX(2) + 55} y={DY - 14} text-anchor="middle" font-size="15" font-weight="700" class="mono" fill="var(--panel)">+1</text>
	</g>
	<text x="450" y="390" text-anchor="middle" font-size="16" fill="var(--secondary)">{line}</text>
</svg>
