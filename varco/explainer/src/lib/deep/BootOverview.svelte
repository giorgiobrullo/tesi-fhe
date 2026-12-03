<script lang="ts">
	let { step }: { step: number } = $props();
	// step 0: the whole picture; steps 1..4: one move at a time
	const lit = $derived(step - 1);
	const BX = (i: number) => 170 + i * 150;
	const moves = [
		{ t: 'riscalare', d: 'dal quadrante alla ruota' },
		{ t: 'girare', d: 'di quanto dice il cifrato' },
		{ t: 'leggere', d: 'la casella sotto la freccia' },
		{ t: 'cambiare chiave', d: 'per poter ripetere' }
	];
</script>

<svg viewBox="0 70 900 240">
	<!-- input and output -->
	<g>
		<rect x="10" y="150" width="130" height="90" rx="14" fill="var(--panel)" stroke="var(--danger)" stroke-width="1.5" />
		<text x="75" y="186" text-anchor="middle" font-size="15" fill="var(--text)">cifrato di <tspan font-family="var(--serif)" font-style="italic">m</tspan></text>
		<text x="75" y="210" text-anchor="middle" font-size="13" fill="var(--danger)">rumore alto</text>
		<rect x="760" y="150" width="130" height="90" rx="14" fill="var(--panel)" stroke="var(--success)" stroke-width="1.5" />
		<text x="825" y="186" text-anchor="middle" font-size="15" fill="var(--text)">cifrato di <tspan font-family="var(--serif)" font-style="italic">f</tspan>(<tspan font-family="var(--serif)" font-style="italic">m</tspan>)</text>
		<text x="825" y="210" text-anchor="middle" font-size="13" fill="var(--success)">rumore basso</text>
	</g>
	<line x1="140" y1="195" x2="760" y2="195" stroke="var(--accent)" stroke-opacity=".45" stroke-width="2" class="a-march" />
	{#each moves as m, i (m.t)}
		{@const on = lit === i}
		{@const done = lit > i}
		<g class="anim" style="opacity:{step === 0 || on || done ? 1 : 0.4}">
			<rect x={BX(i)} y="140" width="130" height="110" rx="14" fill={on ? 'var(--m0)' : 'var(--panel)'} stroke={on ? 'var(--accent)' : 'var(--line)'} stroke-width={on ? 2.5 : 1} class="anim" />
			<text x={BX(i) + 65} y="130" text-anchor="middle" font-size="13" font-weight="700" fill={on ? 'var(--accent)' : 'var(--secondary)'}>{i + 1}</text>
			<text x={BX(i) + 65} y="232" text-anchor="middle" font-size="14" font-weight="600" fill="var(--text)">{m.t}</text>
			<text x={BX(i) + 65} y="276" text-anchor="middle" font-size="13" fill="var(--secondary)">{m.d}</text>
			<!-- small icons -->
			{#if i === 0}
				<line x1={BX(i) + 20} y1="182" x2={BX(i) + 110} y2="182" stroke="var(--secondary)" stroke-width="2" />
				<line x1={BX(i) + 20} y1="202" x2={BX(i) + 65} y2="202" stroke="var(--accent)" stroke-width="2" />
				<path d="M{BX(i) + 100} 186 L{BX(i) + 70} 198" stroke="var(--accent)" stroke-dasharray="3 3" />
			{:else if i === 1}
				<circle cx={BX(i) + 65} cy="190" r="26" fill="none" stroke="var(--secondary)" stroke-width="2" stroke-dasharray="5 4" />
				<path d="M{BX(i) + 88} 176 a26 26 0 0 1 2 22" fill="none" stroke="var(--accent)" stroke-width="2.5" />
				<polygon points="{BX(i) + 65},158 {BX(i) + 59},150 {BX(i) + 71},150" fill="var(--accent)" />
			{:else if i === 2}
				<rect x={BX(i) + 45} y="172" width="40" height="34" rx="6" fill="var(--m2)" stroke="var(--warning)" />
				<text x={BX(i) + 65} y="195" text-anchor="middle" font-size="12" class="mono" fill="var(--text)">f(m)</text>
				<polygon points="{BX(i) + 65},170 {BX(i) + 59},160 {BX(i) + 71},160" fill="var(--accent)" />
			{:else}
				<rect x={BX(i) + 25} y="176" width="34" height="26" rx="6" fill="var(--m3)" />
				<text x={BX(i) + 42} y="194" text-anchor="middle" font-size="11" class="mono" fill="var(--text)">L</text>
				<path d="M{BX(i) + 62} 189 H{BX(i) + 76}" stroke="var(--accent)" stroke-width="2" marker-end="url(#bo-ar)" />
				<rect x={BX(i) + 82} y="180" width="22" height="18" rx="5" fill="var(--m3)" />
				<text x={BX(i) + 93} y="193" text-anchor="middle" font-size="11" class="mono" fill="var(--text)">n</text>
			{/if}
		</g>
	{/each}
	<defs><marker id="bo-ar" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0L10 5L0 10z" fill="var(--accent)" /></marker></defs>
</svg>
