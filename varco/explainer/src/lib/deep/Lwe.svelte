<script lang="ts">
	import Cells from './Cells.svelte';
	let { step }: { step: number } = $props();
	const s = [1, 0, 1];
	let a = $state([5, 12, 7]);
	const reroll = () => (a = a.map(() => Math.floor(Math.random() * 64)));
	$effect(() => {
		if (step !== 3) a = [5, 12, 7];
	});
	const dot = $derived((a[0] * s[0] + a[1] * s[1] + a[2] * s[2]) % 64);
	const e = $derived(step >= 5 ? 9 : 1);
	const phase = $derived(32 + e);
	const b = $derived((dot + phase) % 64);
	// number line 0..64
	const X0 = 60, W = 680, LY = 360;
	const X = (v: number) => X0 + (v / 64) * W;
	const U = (v: number) => (v / 64) * W;
	// bars of b: shown from step 2; from step 4 the key part leaves and the rest slides to 0
	const showBars = $derived(step >= 2);
	const split = $derived(step >= 4);
	const BY = 250;
	const codes = [0, 1, 2, 3];
	const caption = $derived(
		[
			'i simboli del cifrato LWE',
			'prodotti coordinata per coordinata, poi la somma',
			'il corpo b somma tre parti',
			'il server vede a e b, non s: 45 non si scompone',
			'chi ha la chiave toglie ⟨a,s⟩: resta la fase',
			'con e = 9 la fase entra nel settore di m = 3'
		][step]
	);
</script>

<svg viewBox="0 0 800 460">
	<Cells x={250} y={20} values={s} label="s" sub="chiave segreta, bit" hidden={step === 3} tone="var(--m3)" />
	<g class="anim" style="opacity:{step >= 1 ? 1 : 0}"><Cells x={250} y={78} values={a} label="a" sub="maschera, pubblica" /></g>

	<!-- step 0: the symbols -->
	<g class="anim" style="opacity:{step === 0 ? 1 : 0}">
		<text x="250" y="170" font-size="18" fill="var(--text)">
			<tspan font-family="var(--serif)" font-style="italic">m</tspan> = 2  ·  <tspan font-family="var(--serif)" font-style="italic">Q</tspan> = 64
		</text>
	</g>

	<!-- step 1: products appear one by one, then the sum -->
	{#each [0, 1, 2] as i (i)}
		<g class="anim" style="opacity:{step === 1 ? 1 : 0};transform:translateY({step === 1 ? 0 : -14}px);transition-delay:{step === 1 ? 250 + i * 450 : 0}ms">
			<rect x={250 + i * 60} y="136" width="54" height="30" rx="7" fill={s[i] ? 'var(--m0)' : 'var(--subtle)'} />
			<text x={277 + i * 60} y="156" text-anchor="middle" font-size="14" class="mono" fill={s[i] ? 'var(--text)' : 'var(--secondary)'}>{a[i] * s[i]}</text>
		</g>
	{/each}
	<text x="250" y="196" font-size="17" class="mono anim" fill="var(--text)" style="opacity:{step === 1 ? 1 : 0};transition-delay:{step === 1 ? 1700 : 0}ms">
		⟨a,s⟩ = {a[0] * s[0]} + {a[1] * s[1]} + {a[2] * s[2]} ≡ <tspan fill="var(--accent)" font-weight="700">{dot}</tspan>
	</text>

	<!-- formula line for the later steps -->
	<text x="250" y="190" font-size="17" class="mono anim" fill="var(--text)" style="opacity:{step >= 2 ? 1 : 0};transition-delay:{step === 2 ? 1500 : 0}ms">
		{#if step === 3}b = ? + ? + ? = {b}{:else if step <= 3}b = ⟨a,s⟩ + Δm + e = {dot} + 32 + {e} ≡ {b}{:else}φ = b − ⟨a,s⟩ = {b} − {dot} ≡ {phase}{/if}
	</text>

	<!-- the three parts of b -->
	<g class="anim" style="opacity:{showBars ? 1 : 0}">
		<g class="anim" style="transform:translate(0px,{split ? -40 : 0}px);opacity:{split ? 0 : 1}">
			<rect x={X(0)} y={BY} width="1" height="18" fill={step === 3 ? "var(--line)" : "var(--secondary)"} class="anim" style="transform-box:fill-box;transform-origin:left;transform:scaleX({showBars ? U(dot) : 0})" />
			<text x={X(dot / 2)} y={BY - 8} text-anchor="middle" font-size="14" fill="var(--secondary)" opacity={step === 3 ? 0 : 1}>⟨a,s⟩</text>
		</g>
		<g class="anim" style="transform:translateX({split ? -U(dot) : 0}px);transition-delay:{split ? 500 : 0}ms">
			<rect x={X(dot)} y={BY} width="1" height="18" fill={step === 3 ? "var(--line)" : "var(--accent)"} class="anim" style="transform-box:fill-box;transform-origin:left;transform:scaleX({showBars ? U(32) : 0});transition-delay:{step === 2 ? 550 : 0}ms" />
			<text x={X(dot + 16)} y={BY - 8} text-anchor="middle" font-size="14" fill="var(--accent)" opacity={step === 3 ? 0 : 1}>Δm</text>
			<rect x={X(dot + 32)} y={BY} width="1" height="18" fill={step === 3 ? "var(--line)" : "var(--danger)"} class="anim" style="transform-box:fill-box;transform-origin:left;transform:scaleX({showBars ? U(e) : 0});transition-delay:{step === 2 ? 1100 : 0}ms" />
			<text x={X(dot + 32 + e / 2)} y={BY - 8} text-anchor="middle" font-size="14" fill="var(--danger)" opacity={step === 3 ? 0 : 1}>e</text>
		</g>
	</g>

	<!-- number line with the codes, revealed when decrypting -->
	{#each codes as m (m)}
		<g class="anim" style="opacity:{step >= 4 ? 1 : 0};transition-delay:{step === 4 ? 900 : 0}ms">
			{#if m === 0}<rect x={X(0)} y={LY - 16} width={U(8)} height="32" fill="var(--m0)" opacity=".8" /><rect x={X(56)} y={LY - 16} width={U(8)} height="32" fill="var(--m0)" opacity=".8" />{:else}<rect x={X(16 * m - 8)} y={LY - 16} width={U(16)} height="32" fill="var(--m{m})" opacity=".8" />{/if}
			<text x={X(16 * m)} y={LY + 40} text-anchor="middle" font-size="13" class="mono" fill="var(--text)">{16 * m}</text>
			<text x={X(16 * m)} y={LY + 58} text-anchor="middle" font-size="12" fill="var(--secondary)">m = {m}</text>
		</g>
	{/each}
	<line x1={X0} y1={LY} x2={X0 + W} y2={LY} stroke="var(--secondary)" />
	<text x={X0} y={LY + 40} text-anchor="middle" font-size="12" class="mono" fill="var(--secondary)" opacity={step >= 4 ? 0 : 1}>0</text>
	<text x={X0 + W} y={LY + 40} text-anchor="middle" font-size="13" class="mono" fill="var(--secondary)">64 = 0</text>
	<!-- marker: b while encrypting, then the phase -->
	<g class="anim" style="transform:translate({X(step >= 4 ? phase : b)}px,{LY}px);opacity:{step >= 2 ? 1 : 0};transition-delay:{step === 2 ? 1500 : step === 4 ? 600 : 0}ms">
		<line x1="0" y1="-16" x2="0" y2="-50" stroke={step >= 5 ? 'var(--danger)' : step >= 4 ? 'var(--accent)' : 'var(--secondary)'} stroke-width="2.5" />
		<circle r="6.5" fill={step >= 5 ? 'var(--danger)' : step >= 4 ? 'var(--accent)' : 'var(--secondary)'} />
		<text y="-58" text-anchor="middle" font-size="15" font-weight="600" class="mono" fill={step >= 5 ? 'var(--danger)' : step >= 4 ? 'var(--accent)' : 'var(--secondary)'}>{step >= 4 ? `φ = ${phase}` : `b = ${b}`}</text>
	</g>

	{#if step === 3}
		<foreignObject x="575" y="128" width="230" height="50">
			<button class="ctl" type="button" onclick={reroll}>Estrai un'altra maschera</button>
		</foreignObject>
	{/if}
</svg>

<style>
	.ctl{font:600 14px var(--sans);color:var(--accent);background:var(--subtle);border:0;border-radius:20px;padding:9px 16px;cursor:pointer}
</style>
