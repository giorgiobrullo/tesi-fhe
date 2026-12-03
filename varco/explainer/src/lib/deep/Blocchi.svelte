<script lang="ts">
	import { fade } from 'svelte/transition';
	import Wheel, { type Coef } from '../Wheel.svelte';
	import BootSteps from './BootSteps.svelte';
	let { step }: { step: number } = $props();
	const TV: Coef[] = [0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3]
		.map((m) => ({ label: `f(${m})`, tone: m }) as Coef)
		.concat([{ label: '−f(0)', tone: 0 }, { label: '−f(0)', tone: 0 }]);
	const hatch = (a: number) => a >= 14 && a <= 29;
	let err = $state(1);
	const e = $derived(step === 0 ? 1 : step === 1 ? 2 : step === 2 ? 7 : err);
	const addr = $derived((((8 + e) % 32) + 32) % 32);
	const read = $derived(addr < 16 ? TV[addr].label : TV[addr - 16].label.startsWith('−') ? TV[addr - 16].label.slice(1) : '−' + TV[addr - 16].label);
	const ok = $derived(read === 'f(2)');
	const why = $derived(ok ? `dentro il blocco di f(2), che va da 6 a 9` : hatch(addr) ? 'nella metà riflessa: valore con il segno cambiato' : 'fuori dal blocco: valore pulito ma sbagliato');
</script>

<svg viewBox="0 0 860 560">
	<g transform="translate(20 50)"><Wheel coeffs={TV} exp={-addr} {hatch} windowAddrs={[6, 7, 8, 9]} /></g>
	<BootSteps x={115} y={512} active={2} />
	<text x="220" y="242" text-anchor="middle" font-size="12" fill="var(--secondary)">indirizzo</text>
	<text x="220" y="272" text-anchor="middle" font-size="26" font-weight="600" class="mono" fill="var(--text)">8 {e < 0 ? '−' : '+'} {Math.abs(e)}</text>
	<g transform="translate(470 110)">
		<text x="0" y="0" font-size="17" fill="var(--secondary)">m = 2, codifica all'indirizzo 8</text>
		<text x="0" y="44" font-size="30" font-weight="700" class="mono" fill={ok ? 'var(--success)' : 'var(--danger)'}>letto {read}</text>
		<text x="0" y="76" font-size="16" fill="var(--text)">{why}</text>
		{#if step >= 3}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			<foreignObject x="0" y="110" width="340" height="90">
				<label class="ctl"><span>errore: {e > 0 ? '+' : ''}{e} {Math.abs(e) === 1 ? 'posizione' : 'posizioni'}</span>
					<input type="range" min="-6" max="10" step="1" bind:value={err} aria-label="Errore in posizioni" />
				</label>
			</foreignObject>
			<text x="0" y="234" font-size="15" fill="var(--secondary)">nel prototipo i blocchi hanno 128 posizioni,</text>
			<text x="0" y="256" font-size="15" fill="var(--secondary)">e l'errore misurato resta sotto un terzo del margine</text>
		</g>
		{:else if step === 2}
		<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
			<text x="0" y="130" font-size="19" class="mono" fill="var(--text)">f(x + L) = −f(x)</text>
			<text x="0" y="162" font-size="16" fill="var(--secondary)">il padding evita la metà tratteggiata</text>
		</g>
		{/if}
	</g>
</svg>

<style>
	.ctl{display:grid;gap:8px;font:600 14px var(--sans);color:var(--text)}
	.ctl input{width:100%;accent-color:var(--accent)}
</style>
