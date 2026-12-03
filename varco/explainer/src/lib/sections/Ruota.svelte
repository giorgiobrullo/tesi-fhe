<script lang="ts">
	let { step }: { step: number } = $props();
	const N = 32, ST = 360 / N, C = 200, R1 = 176, R0 = 112;
	const coef: [number, number][] = [[0,1],[0,1],[1,1],[1,1],[1,1],[1,1],[2,1],[2,1],[2,1],[2,1],[3,1],[3,1],[3,1],[3,1],[0,-1],[0,-1]];
	const mod = (a: number, n: number) => ((a % n) + n) % n;
	const readAt = (a: number): [number, number] => {
		a = mod(a, N);
		if (a < 16) return coef[a];
		const c = coef[a - 16];
		return [c[0], -c[1]];
	};
	const mirror = (a: number) => mod(a, N) >= 14 && mod(a, N) <= 29;
	const lab = (v: [number, number]) => (v[1] < 0 ? '−' : '') + 'f(' + v[0] + ')';
	const pt = (r: number, d: number) => {
		const t = ((d - 90) * Math.PI) / 180;
		return [C + r * Math.cos(t), C + r * Math.sin(t)];
	};
	const sectors = Array.from({ length: N }, (_, a) => {
		const p1 = pt(R1, (a - 0.5) * ST), p2 = pt(R1, (a + 0.5) * ST), p3 = pt(R0, (a + 0.5) * ST), p4 = pt(R0, (a - 0.5) * ST);
		return { a, d: `M${p1} A${R1} ${R1} 0 0 1 ${p2} L${p3} A${R0} ${R0} 0 0 0 ${p4}Z`, v: readAt(a), lp: pt((R1 + R0) / 2 + 4, a * ST), np: pt(R0 - 13, a * ST) };
	});

	// exponent of the rotation for each step; step 2 animates -14 then -9 (the two CMux)
	let exp = $state(0);
	const err = $derived(step >= 4 ? 2 : 1);
	const addr = $derived(8 + err);
	$effect(() => {
		let t: ReturnType<typeof setTimeout> | undefined;
		if (step <= 1) exp = 0;
		else if (step === 2) {
			exp = -14;
			t = setTimeout(() => (exp = -9), 1100);
		} else exp = -addr;
		return () => clearTimeout(t);
	});
	const read = $derived(readAt(-exp));
	const caption = $derived(
		[
			'la tabella: ogni valore su un blocco di quattro caselle',
			'il cifrato chiede di girare di 9, ma il server non lo sa',
			exp === -14 ? 'gira di −14 (b̃, pubblico)…' : '…poi il CMux del bit 1 aggiunge 5: totale −9',
			'sotto la freccia: f(2), un cifrato nuovo e pulito',
			'errore 2: si legge f(3), pulito ma sbagliato',
			'nel prototipo: 2.048 caselle, blocchi da 128, 859 CMux'
		][step]
	);
	const ok = $derived(read[0] === 2 && read[1] === 1);
</script>

<svg viewBox="0 0 400 440">
	<defs>
		<pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
			<rect width="6" height="6" fill="var(--mirror)" />
			<line x1="0" y1="0" x2="0" y2="6" stroke="var(--line)" stroke-width="2" />
		</pattern>
	</defs>
	<g class="anim" style="transform-origin:{C}px {C}px;transform:rotate({exp * ST}deg)">
		{#each sectors as s (s.a)}
			<path d={s.d} fill={mirror(s.a) ? 'url(#hatch)' : `var(--m${s.v[0]})`} stroke="var(--panel)" stroke-width="1.2" />
			<text x={s.lp[0]} y={s.lp[1]} text-anchor="middle" dominant-baseline="middle" font-size="10" class="mono" fill={mirror(s.a) ? 'var(--secondary)' : 'var(--text)'} transform="rotate({s.a * ST} {s.lp[0]} {s.lp[1]})">{lab(s.v)}</text>
			<text x={s.np[0]} y={s.np[1]} text-anchor="middle" dominant-baseline="middle" font-size="9" class="mono" fill="var(--secondary)">{s.a}</text>
		{/each}
	</g>
	<polygon points="200,8 188,28 212,28" fill="var(--accent)" />
	<text x={C} y={C - 8} text-anchor="middle" font-size="12" fill="var(--secondary)">esponente</text>
	<text x={C} y={C + 16} text-anchor="middle" font-size="22" font-weight="600" class="mono" fill="var(--text)">{exp}</text>
	{#if step === 1}
		<text x={C} y={C + 40} text-anchor="middle" font-size="12" class="mono" fill="var(--secondary)">ã = (5, 3), b̃ = 14</text>
	{/if}
	{#if step >= 3 && step <= 4}
		<text x={C} y={C + 44} text-anchor="middle" font-size="15" font-weight="600" fill={ok ? 'var(--success)' : 'var(--danger)'}>letto {lab(read)}</text>
	{/if}
	<text x={C} y="428" text-anchor="middle" font-size="13" fill="var(--secondary)">{caption}</text>
</svg>
