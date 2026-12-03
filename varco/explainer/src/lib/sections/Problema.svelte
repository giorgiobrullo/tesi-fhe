<script lang="ts">
	let { step }: { step: number } = $props();
	const seen = [[''], ['vede la foto'], ['vede i numeri', 'del volto'], ['vede solo numeri', 'che sembrano casuali']];
	const packetX = $derived(step === 0 ? 0 : 100);
</script>

<svg viewBox="0 0 540 360">
	<!-- phone -->
	<g transform="translate(40 70)">
		<rect width="120" height="210" rx="22" fill="var(--subtle)" stroke="var(--line)" />
		<rect x="12" y="22" width="96" height="150" rx="10" fill="var(--panel)" stroke="var(--line)" />
		<circle cx="60" cy="82" r="22" fill="none" stroke="var(--secondary)" stroke-width="2" />
		<path d="M28 150c6-22 58-22 64 0" fill="none" stroke="var(--secondary)" stroke-width="2" />
		<text x="60" y="198" text-anchor="middle" font-size="13" fill="var(--secondary)">telefono</text>
	</g>
	<!-- server -->
	<g transform="translate(380 70)">
		<rect width="120" height="210" rx="14" fill="var(--subtle)" stroke="var(--line)" />
		{#each [0, 1, 2] as i (i)}
			<rect x="14" y={20 + i * 34} width="92" height="24" rx="5" fill="var(--panel)" stroke="var(--line)" />
			<circle cx="28" cy={32 + i * 34} r="3" fill="var(--success)" />
		{/each}
		<text x="60" y="150" text-anchor="middle" font-size="12" fill="var(--secondary)">galleria</text>
		<text x="60" y="166" text-anchor="middle" font-size="12" fill="var(--secondary)">degli iscritti</text>
		<text x="60" y="198" text-anchor="middle" font-size="13" fill="var(--secondary)">server</text>
	</g>
	<!-- arrow -->
	<path d="M175 175H365" stroke="var(--line)" stroke-width="2" stroke-dasharray="5 6" />
	<!-- packet -->
	<g class="anim" style="transform:translate({packetX}px,0);opacity:{step === 0 ? 0 : 1}">
		<g transform="translate(176 146)">
			<rect x="-12" width="90" height="58" rx="10" fill="var(--panel)" stroke={step === 3 ? 'var(--success)' : 'var(--danger)'} stroke-width="1.5" />
			{#key step}<g class="a-fade">
			{#if step === 1}
				<circle cx="33" cy="24" r="11" fill="none" stroke="var(--danger)" stroke-width="2" />
				<path d="M17 50c4-12 28-12 32 0" fill="none" stroke="var(--danger)" stroke-width="2" />
			{:else if step === 2}
				<text x="33" y="25" text-anchor="middle" font-size="10" class="mono" fill="var(--danger)">0,12 −0,03</text>
				<text x="33" y="42" text-anchor="middle" font-size="10" class="mono" fill="var(--danger)">0,07 …</text>
			{:else if step === 3}
				<rect x="21" y="27" width="24" height="19" rx="4" fill="none" stroke="var(--success)" stroke-width="2" />
				<path d="M26 27v-6a7 7 0 0 1 14 0v6" fill="none" stroke="var(--success)" stroke-width="2" />
			{/if}
			</g>{/key}
		</g>
	</g>
	<!-- response -->
	<g class="anim" style="opacity:{step === 3 ? 1 : 0}">
		<path d="M365 235H175" stroke="var(--success)" stroke-width="1.5" marker-end="url(#ah)" />
		<text x="270" y="256" text-anchor="middle" font-size="13" fill="var(--success)">risposta cifrata: identità oppure 0</text>
	</g>
	<defs><marker id="ah" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="var(--success)" /></marker></defs>
	<!-- what the server sees -->
	<text x="440" y="318" text-anchor="middle" font-size="14" font-weight="600" fill={step === 3 ? 'var(--success)' : 'var(--danger)'} class="anim" style="opacity:{step === 0 ? 0 : 1}">{#each seen[step] as l, i (i)}<tspan x="440" dy={i === 0 ? 0 : 18}>{l}</tspan>{/each}</text>
</svg>
