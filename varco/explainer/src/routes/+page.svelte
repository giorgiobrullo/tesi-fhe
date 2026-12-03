<script lang="ts">
	import Chapter, { type Step, type Align } from '#lib/Chapter.svelte';
	import Problema from '#lib/sections/Problema.svelte';
	import Embedding from '#lib/sections/Embedding.svelte';
	import Decisione from '#lib/sections/Decisione.svelte';
	import Interi from '#lib/sections/Interi.svelte';
	import Cifre from '#lib/sections/Cifre.svelte';
	import Torneo from '#lib/sections/Torneo.svelte';
	import Risposta from '#lib/sections/Risposta.svelte';
	import Lwe from '#lib/deep/Lwe.svelte';
	import Lineari from '#lib/deep/Lineari.svelte';
	import Glwe from '#lib/deep/Glwe.svelte';
	import BootOverview from '#lib/deep/BootOverview.svelte';
	import Riscala from '#lib/deep/Riscala.svelte';
	import Accumulatore from '#lib/deep/Accumulatore.svelte';
	import Estrai from '#lib/deep/Estrai.svelte';
	import Blocchi from '#lib/deep/Blocchi.svelte';
	import HeadStart from '#lib/deep/HeadStart.svelte';
	import Selettore from '#lib/deep/Selettore.svelte';
	import { resolve } from '$app/paths';

	const L = 'left', R = 'right';
	const faq = [
		{ q: 'Se il server non vede niente, chi apre la porta?', a: "Il dispositivo. La risposta torna cifrata, il telefono la decifra con la sua chiave e decide. Il server sa soltanto che è arrivata una richiesta e quando." },
		{ q: 'Il server potrebbe fingere di fare il calcolo?', a: "In questo prototipo sì. Il telefono controlla che chiave, galleria e numero di operazioni siano quelli dichiarati, ma non può dimostrare che il calcolo sia stato eseguito davvero. È uno dei limiti dichiarati nella tesi." },
		{ q: 'Anche la galleria degli iscritti è cifrata?', a: "No. I riferimenti degli iscritti stanno in chiaro sul server: la cifratura protegge la richiesta. È proprio questo a rendere economico il calcolo degli score, che usa i riferimenti come numeri noti." },
		{ q: 'Il server capisce se la stessa persona torna due volte?', a: "No. Ogni richiesta è una cifratura nuova, con maschera ed errore estratti a caso, quindi due richieste dello stesso volto producono numeri diversi. Restano visibili solo l'orario e il dispositivo da cui arrivano." },
		{ q: 'Perché sul server della demo servono quasi 20 secondi?', a: "Con 120 iscritti una richiesta esegue 1.111 rotazioni della ruota, e quel server ha quattro core. Lo stesso programma su un Apple M4 Max impiega circa 1,9 secondi." },
		{ q: 'Basta mostrare una foto stampata?', a: "Sugli iPhone con fotocamera TrueDepth l'app misura anche la profondità del volto e rifiuta superfici piatte. È un deterrente sul telefono, non una garanzia del sistema: un telefono manomesso può saltare il controllo." },
		{ q: 'Il rumore può far sbagliare il risultato?', a: "In teoria sì, se uscisse da un blocco. Nelle misure su 40 richieste l'errore è rimasto sotto un terzo del margine disponibile, e tutte le prove hanno restituito il risultato atteso. Una probabilità di errore dimostrata per l'intero circuito resta un lavoro futuro." },
		{ q: 'Che cosa resta sul telefono?', a: "Le immagini, l'embedding e la chiave segreta, di 24 kB. Al server arriva una volta la chiave di valutazione, circa 307 MB, che permette di calcolare sui cifrati ma non di decifrarli." }
	];
	const s = (text: string, _side?: string, f?: Step['faq']): Step => ({ text, faq: f });
	type P = [[number, number], Align, ([number, number] | null)?, number?];
	// where each note sits in its graphic (viewBox units), which way it opens and what it points to
	const POS: Record<string, (P | null)[]> = {
		problema: [null, [[0, 0], 'r', [362, 138]], [[0, 0], 'r', [309, 218]], [[0, 0], 'r', [300, 222]]],
		volto: [[[0, 0], 'r', [58, 124]], [[0, 0], 'r', [314, 266]], [[0, 0], 'r', [268, 132]]],
		decisione: [null, [[0, 0], 'r', [167, 46]], [[0, 0], 'r', [274, 22]], [[0, 0], 'r', [385, 305]]],
		interi: [[[0, 0], 'r', [270, 102]], [[0, 0], 'r', [362, 66]], [[0, 0], 'r', [488, 84]], null],
		lwe: [null, [[0, 0], 'r', [560, 192]], [[0, 0], 'r', [552, 259]], [[0, 0], 'r', [310, 10]], [[0, 0], 'r', [428, 326]], [[0, 0], 'r', [513, 326]]],
		lineari: [null, [[0, 0], 'r', [446, 156]], [[0, 0], 'r', [608, 372]], [[0, 0], 'r', [619, 372]]],
		glwe: [null, [[0, 0], 'r', [194, 188]], [[0, 0], 'r', [594, 324]], [[0, 0], 'r', [432, 232]], [[0, 0], 'r', [194, 188]]],
		bootstrap: [null, [[0, 0], 'r', [235, 102]], [[0, 0], 'r', [385, 102]], [[0, 0], 'r', [535, 102]], [[0, 0], 'r', [685, 102]]],
		riscala: [[[0, 0], 'r', [352, 150]], [[0, 0], 'r', [470, 248]], [[0, 0], 'r', [430, 44]], [[0, 0], 'r', [446, 270]], [[0, 0], 'r', [606, 220]], [[0, 0], 'r', [592, 410]]],
		ruota: [[[0, 0], 'r', [220, 442]], [[0, 0], 'r', [264, 262]], [[0, 0], 'r', [760, 90]], [[0, 0], 'r', [560, 90]], [[0, 0], 'r', [244, 46]]],
		estrai: [[[0, 0], 'r', [198, 166]], [[0, 0], 'r', [802, 230]], [[0, 0], 'r', [367, 76]], [[0, 0], 'r', [357, 326]]],
		blocchi: [[[0, 0], 'r', [155, 72]], [[0, 0], 'r', [262, 64]], [[0, 0], 'r', [262, 64]], [[0, 0], 'r', [458, 236]]],
		cifre: [[[0, 0], 'r', [150, 107]], [[0, 0], 'r', [315, 198]], [[0, 0], 'r', [664, 250]], [[0, 0], 'r', [455, 198]]],
		confronto: [[[0, 0], 'r', [138, 82]], [[0, 0], 'r', [138, 82]], [[0, 0], 'r', [410, 242]], [[0, 0], 'r', [482, 302]]],
		selettore: [[[0, 0], 'r', [452, 52]], [[0, 0], 'r', [356, 386]], [[0, 0], 'r', [244, 46]], [[0, 0], 'r', [244, 46]]],
		torneo: [[[0, 0], 'r', [279, 54]], [[0, 0], 'r', [466, 152]], [[0, 0], 'r', [466, 134]], [[0, 0], 'r', [539, 262]]],
		risposta: [[[0, 0], 'r', [432, 130]], [[0, 0], 'r', [424, 242]], [[0, 0], 'r', [240, 66]]]
	};
	const VB: Record<string, string> = {
		problema: '-260 -40 1060 440', volto: '-330 0 1060 400', decisione: '-40 -20 960 400', interi: '-20 -150 580 520',
		lwe: '0 0 1000 560', lineari: '0 0 1000 560', glwe: '0 0 1000 480', riscala: '0 0 1000 560', ruota: '0 0 900 620',
		estrai: '0 0 900 660', blocchi: '0 0 860 640', cifre: '0 0 1000 520', confronto: '0 0 780 420', selettore: '0 0 900 640',
		torneo: '0 0 880 400', risposta: '0 0 800 360'
	};
	const MAP = [
		['problema', 'Problema'], ['volto', 'Volto'], ['decisione', 'Decisione'], ['interi', 'Interi'], ['lwe', 'Cifrato'], ['lineari', 'Somme'],
		['glwe', 'Polinomi'], ['bootstrap', 'Bootstrapping'], ['riscala', 'Riscalare'], ['ruota', 'Ruota'], ['estrai', 'Estrazione'], ['blocchi', 'Blocchi'], ['cifre', 'Cifre'],
		['confronto', 'Confronto'], ['selettore', 'Selettore'], ['torneo', 'Torneo'], ['risposta', 'Risposta']
	];
	let here = $state(-1);
	$effect(() => {
		const io = new IntersectionObserver(
			(es) => {
				for (const e of es) if (e.isIntersecting) here = MAP.findIndex((m) => m[0] === e.target.id);
			},
			{ rootMargin: '-50% 0px -50% 0px' }
		);
		for (const [id] of MAP) {
			const el = document.getElementById(id);
			if (el) io.observe(el);
		}
		const top = new IntersectionObserver(([e]) => { if (e.isIntersecting) here = -1; }, { rootMargin: '-50% 0px -50% 0px' });
		for (const id of ['inizio', 'domande']) { const el = document.getElementById(id); if (el) top.observe(el); }
		return () => { io.disconnect(); top.disconnect(); };
	});
	function key(e: KeyboardEvent) {
		const tag = (e.target as HTMLElement)?.tagName;
		if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || ((tag === 'BUTTON' || tag === 'SUMMARY' || tag === 'A') && e.key === ' ') || e.metaKey || e.ctrlKey || e.altKey) return;
		const fwd = ['ArrowDown', 'ArrowRight', 'PageDown'].includes(e.key) || (e.key === ' ' && !e.shiftKey);
		const back = ['ArrowUp', 'ArrowLeft', 'PageUp'].includes(e.key) || (e.key === ' ' && e.shiftKey);
		if (!fwd && !back) return;
		const all = [...document.querySelectorAll<HTMLElement>('[data-step]')];
		if (!all.length) return;
		const mid = innerHeight / 2;
		let cur = all.findIndex((el) => { const r = el.getBoundingClientRect(); return r.top <= mid && r.bottom >= mid; });
		if (cur < 0) cur = fwd ? all.findIndex((el) => el.getBoundingClientRect().top > mid) - 1 : all.findIndex((el) => el.getBoundingClientRect().top > mid);
		const next = fwd ? cur + 1 : cur - 1;
		if (next < 0 || next >= all.length) return;
		e.preventDefault();
		all[next].scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'center' });
	}
	const place = (id: string, arr: Step[]): Step[] =>
		arr.map((st, i) => {
			const p = POS[id]?.[i];
			return p ? { ...st, to: p[2] ?? undefined } : st;
		});
</script>

<svelte:window onkeydown={key} />

<svelte:head>
	<title>Varco · Come funziona</title>
	<meta name="description" content="Come un server può riconoscere un volto lavorando soltanto su dati cifrati, spiegato un passo alla volta." />
</svelte:head>

<header class="hero" id="inizio">
	<h1>Come si riconosce un volto senza vederlo</h1>
	<p class="lead">Un server decide se aprire una porta lavorando soltanto su dati cifrati: non vede la foto e non vede nemmeno la risposta. Questa pagina segue il percorso dal volto all'identità, prima con le idee e poi con i simboli e i numeri della tesi.</p>
	<div class="cta">
		<a class="primary" href="#problema">Inizia</a>
		<a href={resolve('/sintesi')}>Sintesi a schermo intero</a>
		<a href="#domande">Domande</a>
	</div>
</header>

<main>
	<Chapter id="problema" title="Un server che vede troppo" deck="Riconoscere un volto richiede di confrontarlo con quelli degli iscritti. Il problema è chi fa il confronto, e che cosa vede mentre lo fa."
		steps={place('problema', [
			s("All'ingresso di un edificio un telefono fotografa chi si presenta e chiede a un server: <b>è una persona autorizzata?</b> Il server conserva i riferimenti degli iscritti."),
			s("Se il telefono invia la foto, il server la vede. Potrebbe conservarla, cercarla in altre raccolte di volti o ricavarne età e aspetto: usi che nessuno ha chiesto.", R),
			s("Inviare soltanto i numeri del volto, l'<b>embedding</b>, non basta: sono costruiti apposta per riconoscere una persona, e da essi si possono ricostruire immagini somiglianti."),
			s("Con la <b>crittografia omomorfica</b> il telefono invia un cifrato. Il server calcola lo stesso la risposta, ma vede soltanto numeri che sembrano casuali, e la risposta resta cifrata fino al telefono.", R,
				[{ q: 'Quindi il server non sa nemmeno se mi ha fatto entrare?', a: "Esatto. La risposta la legge solo il dispositivo, che poi comanda la porta." }])
		])}>
		{#snippet graphic(step)}<Problema {step} />{/snippet}
	</Chapter>

	<Chapter id="volto" title="Il volto diventa un punto" deck="Una rete neurale traduce ogni foto in una lista di numeri. Due foto della stessa persona danno liste simili."
		steps={place('volto', [
			s("La rete trasforma ogni foto in un vettore di <b>512 numeri</b>. Qui ne usiamo due, così ogni foto diventa un punto su un piano.", L,
				[{ q: 'Sono misure del naso, degli occhi?', a: "No. Sono caratteristiche che la rete ha imparato da sola su milioni di foto. Nessun numero, preso da solo, ha un significato leggibile: conta il vettore intero." }]),
			s("La rete affida l'identità alla <b>direzione</b> del vettore, non alla sua lunghezza. Ogni vettore viene quindi diviso per la propria lunghezza, e tutti i punti finiscono sul cerchio di raggio uno.", R,
				[{ q: 'E se la rete non ha mai visto la mia faccia?', a: "Non serve. Ha imparato ad avvicinare le foto della stessa persona anche per persone mai viste. All'iscrizione si salva il tuo vettore, e le richieste successive si confrontano con quello." }]),
			s("Le due foto di Anna puntano quasi nella stessa direzione, quella di Luca no. Sul cerchio un angolo piccolo significa punti vicini: distanza e somiglianza dicono la stessa cosa. La distanza al quadrato fra due punti si scrive <var>d</var>² e sarà la base del punteggio nel prossimo capitolo.")
		])}>
		{#snippet graphic(step)}<Embedding {step} />{/snippet}
	</Chapter>

	<Chapter id="decisione" title="Il più vicino, se è abbastanza vicino" deck="La decisione ha due parti: trovare l'iscritto più simile e controllare che lo sia abbastanza."
		steps={place('decisione', [
			s("Il server confronta la richiesta con ogni iscritto e ottiene un punteggio, lo <b>score</b>: è la distanza al quadrato vista prima, meno una quantità uguale per tutti i candidati. Più è basso, più i volti si somigliano."),
			s("Sceglie il candidato con lo score più basso.", R),
			s("Poi controlla la <b>soglia</b>: accetta solo se lo score non la supera. Qui 18 ≤ 30, quindi entra A. Ogni iscritto può avere la propria soglia; nell'esempio è 30 per tutti, nel prototipo 273.", L,
				[{ q: 'Come si sceglie la soglia?', a: "Su foto di persone non iscritte: si prende il valore che lascia passare al più l'1% degli sconosciuti. Nel progetto, su fotografie reali, la soglia è 273." }]),
			s("Con un'altra persona il minimo è 38, sopra la soglia: la risposta è <b>0</b>, cioè rifiuto. Il server restituisce soltanto un'identità oppure 0, mai gli score.", R,
				[{ q: 'Perché non restituire gli score?', a: "Perché rivelerebbero la galleria: con 513 richieste scelte apposta si ricostruirebbero esattamente tutti i riferimenti degli iscritti." }])
		])}>
		{#snippet graphic(step)}<Decisione {step} />{/snippet}
	</Chapter>

	<Chapter id="interi" title="Numeri interi" deck="Il calcolo cifrato che useremo è esatto sugli interi, e costa di più quanto più i numeri sono grandi."
		steps={place('interi', [
			s("Ogni coordinata va portata su un righello con poche tacche, e diventa un intero piccolo."),
			s("<b>Arrotondamento</b>: le tacche sono ogni 0,25, quindi la tacca 1 vale 0,25 e la tacca 2 vale 0,5. Il valore 0,3 cade a 1,2 tacche e diventa 1. Su ogni coordinata si perde al più mezza tacca.", R),
			s("<b>Saturazione</b>: il righello finisce alla tacca 2. Il valore 0,8 cadrebbe a 3,2 tacche e viene fermato a 2, come se valesse 0,5. Succede soltanto ai valori fuori scala."),
			s("Nel progetto il righello ha sette valori, da −3 a 3. La saturazione tocca circa lo 0,1% delle coordinate, e la quota di iscritti riconosciuti passa dal 95,98% al 95,93%.", R,
				[{ q: 'Perché non usare direttamente i numeri con la virgola?', a: "Lo schema usato, TFHE, è esatto sugli interi. Con numeri approssimati, come nello schema CKKS, anche il confronto diventerebbe approssimato, e nelle prove è risultato pure più lento." }])
		])}>
		{#snippet graphic(step)}<Interi {step} />{/snippet}
	</Chapter>

	<div class="part">
		<p class="part-label">Seconda parte</p>
		<p class="part-text">Da qui usiamo i simboli e gli esempi della tesi. Bastano numeri piccoli, su un quadrante di 64 posizioni, per vedere ogni passaggio.</p>
	</div>

	<Chapter id="lwe" interactive title="Il cifrato LWE" deck="Un messaggio, una chiave, una maschera e un po' di rumore: gli ingredienti di ogni cifrato del circuito."
		steps={place('lwe', [
			s("Un cifrato nasconde un piccolo intero <var>m</var>, il messaggio. Servono una <b>chiave segreta</b> <var>s</var>, un vettore di bit, e un modulo <var>Q</var>: si conta da 0 a <var>Q</var> − 1 e poi si ricomincia. Qui <var>Q</var> = 64, <var>s</var> = (1, 0, 1) e <var>m</var> = 2.", L,
				[{ q: 'Perché la chiave è fatta di bit?', a: "Perché il bootstrapping, più avanti, procede un bit della chiave alla volta. Per LWE le chiavi binarie sono state dimostrate equivalenti al caso generale." }]),
			s("Per cifrare si estrae a caso la <b>maschera</b> <var>a</var> = (5, 12, 7), lunga quanto la chiave, e si calcola <span class='m'>⟨a,s⟩ = 5·1 + 12·0 + 7·1 = 12</span>: si moltiplicano le coordinate a coppie e si somma. È il numero che nasconderà il messaggio. Il simbolo ≡ che compare nel grafico vuol dire «riportato fra 0 e 63», come sul quadrante.", R),
			s("Il <b>corpo</b> <var>b</var> somma tre parti: il numero della chiave, il messaggio moltiplicato per la scala <var>Δ</var> = 16 e un piccolo <b>errore</b> casuale <var>e</var> = 1. Quindi <span class='m'>b = ⟨a,s⟩ + Δm + e = 45</span>, e il cifrato è la coppia (<var>a</var>, <var>b</var>). I valori 0, 16, 32 e 48 si chiamano <b>codifiche</b> dei messaggi 0, 1, 2 e 3.", L,
				[{ q: 'A che cosa serve Δ?', a: "Distanzia i messaggi possibili: 0, 1, 2 e 3 finiscono a 0, 16, 32 e 48. Fra due messaggi resta spazio, e un errore piccolo non li confonde." }]),
			s("Il server vede <var>a</var> e <var>b</var>, non <var>s</var>. Sa che 45 è la somma di tre parti, ma non quanto vale ciascuna. Senza la chiave, <var>b</var> sembra un numero estratto a caso e non dice nulla su <var>m</var>: è l'ipotesi LWE su cui si basa la sicurezza.", R,
				[{ q: 'E se provasse tutte le chiavi?', a: "Qui le chiavi possibili sono 8 e basterebbe provarle. Nel prototipo la chiave ha 859 bit: le combinazioni sono un numero di 259 cifre." },
				 { q: "Perché serve l'errore?", a: "Senza errore ogni cifrato sarebbe un'equazione esatta, e con abbastanza cifrati la chiave si troverebbe risolvendo un sistema lineare. L'errore rende le equazioni approssimate, ed è questo a renderle difficili." }]),
			s("Chi possiede <var>s</var> ricalcola ⟨<var>a</var>,<var>s</var>⟩ e lo toglie. Resta la <b>fase</b> <span class='m'>φ = b − ⟨a,s⟩ = Δm + e = 33</span>, la cui codifica più vicina è 32: il messaggio è 2."),
			s("L'errore è innocuo finché resta sotto <var>Δ</var>/2 = 8. Con <var>e</var> = 9 la fase sarebbe 41, più vicina a 48, e il messaggio decifrato diventerebbe 3.", R)
		])}>
		{#snippet graphic(step)}<Lwe {step} />{/snippet}
	</Chapter>

	<Chapter id="lineari" title="Calcolare senza la chiave" deck="Somme e prodotti per numeri noti si fanno direttamente sui cifrati. Il prezzo è un rumore che cresce."
		steps={place('lineari', [
			s("Due cifrati con la stessa chiave: <var>c</var>₁ contiene 2 con errore 1, <var>c</var>₂ contiene 1 con errore 1. Ogni cifrato è una riga di numeri, la maschera e in fondo il corpo."),
			s("Il server li somma <b>componente per componente</b>, modulo 64, senza la chiave e senza sapere che cosa sta sommando.", R,
				[{ q: 'Perché funziona?', a: "Perché la relazione b = ⟨a,s⟩ + Δm + e si somma parte per parte: le maschere con le maschere, i messaggi con i messaggi, gli errori con gli errori." }]),
			s("Decifrando la somma, con <var>s</var> = (1, 0, 1): ⟨(8, 21, 27), <var>s</var>⟩ = 8 + 27 = 35. La fase è 21 − 35 = −14, che riportato fra 0 e 63 diventa 50, e la codifica più vicina è 48, cioè 3 = 2 + 1. L'errore è 2 = 1 + 1."),
			s("Moltiplicare per un numero noto <var>w</var> moltiplica messaggio ed errore: con <var>w</var> = 3, messaggio 3 ed errore 3. Gli score si calcolano con operazioni di questo tipo, somme e prodotti per i numeri della galleria, come si vedrà nel prossimo capitolo.", R,
				[{ q: 'E moltiplicare due cifrati fra loro?', a: "Con queste operazioni non si può, perché comparirebbero prodotti dei coefficienti della chiave. Servirebbero strumenti molto più costosi: per questo il progetto sfrutta la galleria in chiaro." }])
		])}>
		{#snippet graphic(step)}<Lineari {step} />{/snippet}
	</Chapter>

	<Chapter id="glwe" title="Polinomi: liste che girano" deck="Finora un cifrato nascondeva un solo numero. Ma la query ha 512 numeri, e per confrontare servirà una tabella da far girare. Entrambe le cose si fanno con i polinomi."
		steps={place('glwe', [
			s("Due problemi ci portano qui. Il primo: la query ha 512 coordinate, e cifrarle una per una vorrebbe dire 512 cifrati e 512 calcoli per ogni iscritto. Il secondo: per confrontare servirà leggere una tabella senza sapere dove guardare, e per farlo serve qualcosa che si possa <b>far girare</b>."),
			s("Un polinomio <span class='m'>P(X) = t₀ + t₁X + t₂X² + t₃X³</span> qui è soltanto una lista di <var>L</var> numeri, nell'esempio <var>L</var> = 4. La potenza di <var>X</var> indica la posizione nella lista, niente di più.", R),
			s("Primo problema risolto: un cifrato <b>GLWE</b> è come un cifrato LWE, ma fatto di liste: <span class='m'>B = A·S + ΔM + E</span>, dove <var>A</var> è la maschera e <var>S</var> la chiave, ora anch'esse liste, e <var>A</var>·<var>S</var> è il loro prodotto, qui già calcolato. Ogni casella di <var>M</var> è un messaggio, quindi il telefono cifra le 512 coordinate della query in <b>un solo cifrato</b>."),
			s("Ora lo score. Chiamiamo <var>q</var> la query e <var>g</var> il riferimento di un iscritto. Lo score vale <span class='m'>‖g‖² − 2⟨q,g⟩</span>: ‖<var>g</var>‖² il server lo calcola in chiaro, quindi gli serve solo il prodotto scalare ⟨<var>q</var>,<var>g</var>⟩. Moltiplicando la lista della query per quella del riferimento scritta al contrario, ⟨<var>q</var>,<var>g</var>⟩ finisce in una sola casella. È un prodotto per una lista nota, quindi senza bootstrapping.", R,
				[{ q: 'Allora gli score non costano quasi nulla?', a: "Costano poco rispetto al resto, perché non richiedono bootstrapping. Il tempo si spende nei confronti." }]),
			s("Secondo problema: moltiplicare per <var>X</var> fa avanzare tutta la lista di un posto, e l'ultimo numero torna in testa con il segno cambiato, perché qui <span class='m'>X<sup>L</sup> = −1</span>. È una lista che gira: sarà la <b>ruota</b> del bootstrapping.", L,
				[{ q: 'Perché −1 e non +1?', a: "Con L potenza di due, questa scelta rende i prodotti fra polinomi veloci con la trasformata di Fourier. Il segno cambiato è l'effetto collaterale, e conta nel bootstrapping." }])
		])}>
		{#snippet graphic(step)}<Glwe {step} />{/snippet}
	</Chapter>

	<Chapter id="bootstrap" title="Il bootstrapping in quattro mosse" deck="Le somme fanno crescere il rumore, e con somme e prodotti per numeri noti non si ottiene un gradino come «è negativo?». Il bootstrapping prende un cifrato rumoroso e ne restituisce uno pulito, applicando intanto una funzione, per esempio «è negativo?». Prima il quadro intero, poi ogni mossa."
		steps={place('bootstrap', [
			s("Entra un cifrato del messaggio <var>m</var>, con il rumore accumulato dai calcoli. Esce un cifrato di <var>f</var>(<var>m</var>), dove <var>f</var> è una funzione scelta, con il rumore di nuovo basso. Il server non vede mai né <var>m</var> né <var>f</var>(<var>m</var>).", L,
				[{ q: 'Che funzione è f?', a: "Una tabella qualsiasi sui pochi valori ammessi. Nel circuito sono, per esempio, il segno di una differenza fra cifre, la lettura di una cifra dello score o il controllo del selettore." }]),
			s("<b>Riscalare</b>: il cifrato vive su un quadrante molto grande, 2⁶⁴ posizioni nel prototipo e 64 nell'esempio, mentre la ruota ha meno caselle. Si riporta tutto sulla scala della ruota.", R),
			s("<b>Girare</b>: la tabella di <var>f</var> sta sulla ruota, e la si gira di tante caselle quante dice il cifrato. Il server lo fa senza sapere di quante, grazie alla <b>chiave di bootstrapping</b>: una cifratura dei bit della chiave segreta, mandata una volta dal telefono, che permette di girare la ruota ma non di decifrare."),
			s("<b>Leggere</b>: la casella sotto la freccia contiene <var>f</var>(<var>m</var>). Diventa il nuovo cifrato, e il suo rumore non dipende da quello di partenza.", R),
			s("<b>Cambiare chiave</b>: il risultato è cifrato sotto una chiave più lunga, <var>L</var> numeri invece di <var>n</var>. Lo si riporta a quella corta, così può entrare in un altro bootstrapping. I prossimi capitoli seguono le quattro mosse con l'esempio della tesi.")
		])}>
		{#snippet graphic(step)}<BootOverview {step} />{/snippet}
	</Chapter>

	<Chapter id="riscala" title="Mossa 1: riscalare" deck="Il cifrato è misurato sul suo quadrante, mentre la tabella sta su una ruota con meno caselle. Prima di girare la ruota bisogna tradurre le misure da una scala all'altra."
		steps={place('riscala', [
			s("Partiamo dal cifrato dell'esempio. La chiave segreta è <var>s</var> = (1, 0), la maschera <var>a</var> = (10, 6), il messaggio <var>m</var> = 2 e l'errore <var>e</var> = 2. Il quadrante ha <var>Q</var> = 64 posizioni, ma metà resta libera per il bit di padding, quindi i quattro messaggi stanno a 0, 8, 16 e 24: <var>Δ</var> = 8. Il corpo è <span class='m'>b = ⟨a,s⟩ + Δm + e = 10 + 16 + 2 = 28</span>, e la fase <span class='m'>b − ⟨a,s⟩ = 18</span> è la codifica 16 più l'errore 2.", L,
				[{ q: 'Perché lasciare vuota metà quadrante?', a: "Per il segno cambiato di X<sup>L</sup> = −1: sulla ruota, metà delle posizioni legge valori opposti. Lo si vede fra due capitoli. Non serve invece per riscalare: il riscalamento funzionerebbe anche senza." }]),
			s("Il problema: la ruota su cui sta la tabella ha soltanto 2<var>L</var> = 32 caselle, perché da <var>X</var><sup><var>L</var></sup> = −1 segue <var>X</var><sup>2<var>L</var></sup> = 1, e dopo 32 passi si torna all'inizio. I numeri del cifrato invece sono misurati in unità del quadrante, che ne ha 64. Un giro della ruota deve valere un giro del quadrante, quindi una casella vale due unità. Nel prototipo il quadrante ha 2<sup>64</sup> posizioni e la ruota 4.096 caselle.", R,
				[{ q: 'Non basterebbe prendere b modulo 32?', a: "No. 28 su 64 è meno di mezzo giro, mentre 28 caselle su 32 sarebbero quasi un giro intero: la ruota finirebbe in un punto che non c'entra. Bisogna cambiare unità di misura, non tagliare." }]),
			s("La soluzione è <b>riscalare</b>: moltiplicare ogni numero del cifrato per 2<var>L</var>/<var>Q</var> = 32/64, cioè dividerlo per 2, e arrotondare all'intero. La maschera diventa <span class='m'>ã = (5, 3)</span> e il corpo <span class='m'>b̃ = 14</span>. Sulle due righe il punto della fase non si sposta: 18 unità e 9 caselle sono lo stesso punto del giro, misurato con un'unità diversa."),
			s("La fase riscalata si chiama <b>indirizzo</b>: <span class='m'>b̃ − ⟨ã,s⟩ = 14 − 5 = 9</span>. Si è dimezzato tutto, la codifica da 16 a 8 e l'errore da 2 a 1, e l'indirizzo resta nel blocco del messaggio 2. Il server conosce ã e b̃ ma non <var>s</var>, quindi non sa che l'indirizzo è 9: nella mossa 2 girerà la ruota di 9 caselle senza saperlo.", R),
			s("Perché il messaggio non si perde? Nel prototipo la fase è un numero di 64 bit, e riscalare vuol dire dividere per 2<sup>52</sup>: si tengono i 12 bit più alti e si buttano gli altri 52. La codifica ha messo il messaggio proprio in cima, sotto il bit di padding, con <var>Δ</var> = 2<sup>59</sup>, quindi due messaggi distano 128 caselle. Fra il messaggio e il taglio restano 7 bit, cioè ±64 caselle: è lo spazio in cui il rumore può muoversi senza cambiare blocco, ed è deciso prima della cifratura, scegliendo <var>Δ</var>.", L,
				[{ q: 'I bit scartati sono persi per sempre?', a: "No. Il riscalamento serve solo a calcolare di quanto girare la ruota: il cifrato d'ingresso resta in memoria con tutti i suoi bit, e Head Start lo sfrutta per leggere uno score a pezzi." }]),
			s("Nell'esempio i numeri sono pari e dividere per 2 non arrotonda nulla. Se <var>a</var>₁ fosse 11, però, 5,5 diventerebbe 6: ogni coefficiente arrotondato sposta l'indirizzo di al più mezza casella, pesata con il bit della chiave, e con gli 859 coefficienti del prototipo gli scarti si sommano. È il <b>drift</b>, e anche lui deve stare nei ±64 caselle.", R,
				[{ q: 'Come si corregge?', a: "Il server conosce gli arrotondamenti, perché la maschera è pubblica, ma non i bit della chiave che li pesano. Sottrae quindi il valore atteso, metà della loro somma, perché ogni bit vale in media un mezzo." }])
		])}>
		{#snippet graphic(step)}<Riscala {step} />{/snippet}
	</Chapter>

	<Chapter id="ruota" title="Mossa 2: girare la ruota senza guardare" deck="La tabella della funzione sta in un polinomio, l'accumulatore. Il server lo fa girare di una quantità che non conosce."
		steps={place('ruota', [
			s("L'<b>accumulatore</b> è la ruota: parte dalla tabella <var>TV</var> (<i>test vector</i>), scritta nei 16 coefficienti senza rumore, con ogni valore <var>f</var>(<var>m</var>) ripetuto su un blocco di quattro. Le 32 posizioni della ruota leggono i 16 coefficienti, e la metà riflessa li legge con il segno cambiato. Al centro, l'esponente dice di quanto è girata la ruota."),
			s("Primo giro, pubblico: il server moltiplica per <span class='m'>X<sup>−b̃</sup> = X<sup>−14</sup></span>. Mancano ancora ã₁<var>s</var>₁ + ã₂<var>s</var>₂ posizioni, che dipendono dalla chiave.", R),
			s("Ora il primo bit della chiave. Il server prepara due ruote: <var>C</var>₀, la ruota ferma, e <var>C</var>₁, la ruota girata di ã₁ = 5. Il <b>CMux</b> calcola <span class='m'>C₀ + s₁·(C₁ − C₀)</span>, che vale <var>C</var>₀ se <var>s</var>₁ = 0 e <var>C</var>₁ se <var>s</var>₁ = 1. Il server non ha <var>s</var>₁ ma la sua cifratura, presa dalla chiave di bootstrapping, quindi ottiene una delle due ruote senza sapere quale.", L,
				[{ q: 'Non può guardare il risultato e capire se ha girato?', a: "No: anche il risultato è un cifrato, e due cifrature dello stesso contenuto sono numeri diversi. Il server vede soltanto cifrati che cambiano." },
				 { q: 'Che cosa vuol dire GGSW?', a: "È il formato in cui sono cifrati i bit della chiave di bootstrapping. Permette di moltiplicare un cifrato per il valore cifrato, ed è ciò che rende possibile il CMux." }]),
			s("Stesso passo per <var>s</var>₂, con ã₂ = 3. Qui <var>s</var>₂ = 0, e la ruota resta ferma. Nel prototipo questi passi sono 859, uno per bit della chiave, ciascuno con prodotti fra polinomi di 2.048 coefficienti.", R),
			s("In totale la ruota ha girato di <span class='m'>−14 + 5 = −9</span>, cioè di meno l'indirizzo. Sotto la freccia è arrivata la posizione 9, che contiene <var>f</var>(2).")
		])}>
		{#snippet graphic(step)}<Accumulatore {step} />{/snippet}
	</Chapter>

	<Chapter id="estrai" title="Mosse 3 e 4: leggere e cambiare chiave" deck="Dalla ruota esce un cifrato nuovo. Per usarlo in un'altra rotazione va riportato alla chiave corta."
		steps={place('estrai', [
			s("Si estrae il coefficiente 0 dell'accumulatore, cioè la casella sotto la freccia. L'estrazione non aggiunge rumore e dà un cifrato LWE di <var>f</var>(2), con il rumore piccolo e fresco dei CMux: l'errore dell'ingresso è sparito.", L,
				[{ q: "Quindi il rumore dell'ingresso non conta più?", a: "Conta solo per decidere quale casella si legge. Finché resta nel blocco, il valore è giusto e il rumore riparte da un livello fissato: è per questo che il bootstrapping ripulisce." }]),
			s("Il cifrato estratto però usa come chiave i coefficienti della chiave GLWE: <var>L</var> numeri, 16 nell'esempio e 2.048 nel prototipo. La rotazione successiva ne vuole <var>n</var>, 2 nell'esempio e 859 nel prototipo, e costa in proporzione a <var>n</var>.", R),
			s("Il <b>cambio di chiave</b> riporta il cifrato sotto la chiave corta <var>s</var>, ricalcolando ⟨<var>a</var>′,<var>S</var>⟩ con cifrature dei coefficienti di <var>S</var>. Ogni coefficiente si spezza in pezzi piccoli, così il rumore resta basso."),
			s("Il risultato è di nuovo un cifrato sotto <var>s</var>, pronto per un'altra rotazione. Ogni confronto del circuito alterna così rotazioni e cambi di chiave.", R)
		])}>
		{#snippet graphic(step)}<Estrai {step} />{/snippet}
	</Chapter>

	<Chapter id="blocchi" title="Quando il rumore esce dal blocco" deck="La lettura è giusta finché l'indirizzo resta nel blocco del messaggio. Alla fine del capitolo puoi provarlo." interactive
		steps={place('blocchi', [
			s("Il blocco di <var>m</var> = 2 copre le posizioni da 6 a 9: due prima della codifica e una dopo, perché un blocco di quattro caselle non si può centrare. Con errore +1 la freccia cade sull'ultima casella, vicino al bordo."),
			s("Con errore 2 l'indirizzo è 10, già nel blocco di <var>m</var> = 3: si legge <var>f</var>(3), un valore pulito ma sbagliato."),
			s("Con errore 7 l'indirizzo arriva a 15, nella metà riflessa, che legge i valori con il segno cambiato: vale <span class='m'>f(x + L) = −f(x)</span>. È il motivo del bit di padding. Una funzione che rispetta questa regola, come il segno, può invece usare tutta la ruota."),
			s("Ora prova: sposta l'errore con il cursore e guarda dove cade la freccia. Oltre il bordo si legge un valore pulito ma sbagliato.")
		])}>
		{#snippet graphic(step)}<Blocchi {step} />{/snippet}
	</Chapter>

	<Chapter id="cifre" title="Uno score in tre cifre" deck="Uno score può valere fino a 4.095, ma un bootstrapping distingue pochi valori: 16 nel prototipo, 4 nell'esempio della ruota. Lo score si legge a pezzi, con la tecnica Head Start."
		steps={place('cifre', [
			s("Lo score è un intero di 12 bit, cioè scritto con 12 cifre binarie, 0 o 1. Raggruppando i bit a quattro a quattro si ottengono tre cifre in base 16: 459 = 1·256 + 12·16 + 11."),
			s("Un primo bootstrapping legge i bit più alti: la cifra 1. Il server sottrae poi 1·256 e moltiplica il resto, così i bit successivi salgono in cima alla fase.", R,
				[{ q: 'Ma riscalare non butta via i bit bassi dello score?', a: "Solo nella copia usata per decidere la rotazione: per questo il primo bootstrapping vede soltanto la cifra alta. Il cifrato dello score conserva tutti i bit, e il server sottrae 1·256 proprio da lì. Moltiplicando il resto, i bit successivi salgono in cima e sopravvivono al riscalamento della seconda lettura." },
				 { q: 'E se il rumore fa leggere la cifra sbagliata?', a: "Prima di leggere il server sottrae una quantità pubblica, così il rumore può far sbagliare soltanto per difetto. Una cifra in più lascerebbe un resto negativo; una in meno lascia un resto più grande, che si sistema dopo. Per questo la seconda lettura prende cinque bit." }]),
			s("Il secondo bootstrapping legge la cifra centrale. La lettura è spostata apposta verso il basso, e qui dà 11 invece di 12: non è un guasto, si corregge subito dopo. La cifra bassa si ottiene senza bootstrapping, per differenza: 459 − 256 − 11·16 = 27, che supera 15."),
			s("La <b>normalizzazione</b> rimette le cifre in base 16: 27 diventa la cifra 11 con riporto 1, e la cifra centrale torna 12. I normalizzatori condivisi ricavano cifra e riporto da una sola rotazione, e da soli riducono il tempo del 12% circa.", R)
		])}>
		{#snippet graphic(step)}<HeadStart {step} />{/snippet}
	</Chapter>

	<Chapter id="confronto" interactive title="Confrontare cifra per cifra" deck="Con le cifre in mano, due score si confrontano come si farebbe a mano."
		steps={place('confronto', [
			s("Le cifre di 459 sono (1, 12, 11)."),
			s("Come a mano, decide la prima cifra diversa partendo da sinistra. Il server però non procede una cifra alla volta: confronta tutte le cifre insieme e poi pesa i risultati.", R),
			s("470 è lo score di un altro iscritto: 459 è il candidato di sinistra, 470 quello di destra, e vince lo score più basso. Il server sottrae le cifre una a una e ottiene tre differenze fra −15 e 15. Un bootstrapping per cifra ne restituisce il <b>segno</b>: 0, −1 e +1. I tre bootstrapping sono indipendenti e girano in parallelo.", L,
				[{ q: '31 valori in una ruota che ne distingue 16?', a: "La funzione segno rispetta f(x + L) = −f(x), quindi non ha bisogno del bit di padding e usa tutte le 32 posizioni." }]),
			s("La somma con pesi 4, 2 e 1, meno mezza unità, vale −1,5: negativa, quindi vince 459. Ogni peso supera la somma dei pesi minori, così decide la prima cifra diversa, e la mezza unità fa vincere il sinistro a parità.", R)
		])}>
		{#snippet graphic(step)}<Cifre {step} />{/snippet}
	</Chapter>

	<Chapter id="selettore" title="Il selettore" deck="Il confronto produce un bit cifrato β. Serve usarlo per scegliere i dati del vincitore senza leggerlo."
		steps={place('selettore', [
			s("Il confronto produce un bit cifrato <b>β</b>: 0 se vince il sinistro, 1 se vince il destro; nell'esempio di prima vinceva 459, il sinistro, quindi β = 0. Per ogni dato da portare avanti, cioè score, identità e soglia, il valore del vincitore è <span class='m'>ℓ + β·(r − ℓ)</span>: ℓ se vince il sinistro, <var>r</var> se vince il destro. Qui ℓ = 5 e <var>r</var> = 9, per esempio le identità dei due candidati.", L,
				[{ q: 'Non bastava il CMux di prima?', a: "Servirebbe β nel formato GGSW, e ottenerlo costa diversi bootstrapping. Il selettore ottiene la stessa scelta con una sola rotazione." }]),
			s("Il <b>PFKS</b> (<i>private functional key switching</i>), una variante del cambio di chiave, trasforma il cifrato della differenza in un accumulatore: la differenza 4 sulle posizioni della finestra <var>W</var>, zero altrove. Le caselle −4 sono la stessa finestra vista nella metà riflessa. La finestra è scritta nella chiave che genera il telefono.", R),
			s("Un bootstrapping trasforma il risultato del confronto nel <b>controllo</b>, un cifrato il cui indirizzo cade fuori dalla finestra quando β = 0 e dentro quando β = 1. Con β = 0, come nell'esempio, la ruota gira, si legge 0 e resta 5: vince il sinistro."),
			s("Se avesse vinto il destro, con β = 1, l'indirizzo cadrebbe dentro la finestra: si legge 4, e 5 + 4 = 9. Le operazioni del server sono identiche nei due casi. Da una sola rotazione si possono leggere fino a quattro dati, disposti in fasce diverse dello stesso accumulatore.", R)
		])}>
		{#snippet graphic(step)}<Selettore {step} />{/snippet}
	</Chapter>

	<Chapter id="torneo" title="Il torneo" deck="Confronti e selettori si ripetono a coppie, livello dopo livello."
		steps={place('torneo', [
			s("Gli iscritti si sfidano a coppie, e ogni confronto promuove chi ha lo score più basso."),
			s("I confronti di uno stesso livello sono indipendenti e girano in parallelo: con 8 candidati bastano 3 livelli, con i 120 iscritti del prototipo ne bastano 7.", R),
			s("Il vincitore porta con sé identità e soglia, trasportate dai selettori, ma il server non sa chi ha vinto."),
			s("L'ultimo confronto è con la soglia: se il vincitore la rispetta esce la sua identità, altrimenti 0. Con 120 iscritti, in tutto, sono 1.111 rotazioni della ruota.", R,
				[{ q: 'Da dove vengono le 1.111 rotazioni?', a: "Quattro per leggere le cifre di ciascuno dei 120 score, quattro per ciascuno dei 120 confronti, cioè i 119 del torneo e quello con la soglia, e 151 per i selettori." }])
		])}>
		{#snippet graphic(step)}<Torneo {step} />{/snippet}
	</Chapter>

	<Chapter id="risposta" title="Solo il telefono legge l'esito" deck="Alla fine del percorso escono tre cifrati, e una sola persona può leggerli."
		steps={place('risposta', [
			s("Il server restituisce tre cifrati, le cifre dell'identità in base 15, oppure zero. Soltanto il telefono, che ha la chiave, li apre e traduce il numero in un nome."),
			s("Con 120 iscritti il calcolo cifrato richiede circa <b>1,9 s</b> su un Apple M4 Max e circa 18,6 s sul server della dimostrazione, che ha quattro core. In chiaro bastano 21 µs: è il prezzo della riservatezza.", R),
			s("Per tutto il percorso il server non ha mai visto la foto, i numeri del volto, gli score, il vincitore né la risposta.")
		])}>
		{#snippet graphic(step)}<Risposta {step} />{/snippet}
	</Chapter>

	<section class="faq" id="domande" aria-labelledby="faq-t">
		<h2 id="faq-t">Domande che vengono in mente</h2>
		{#each faq as f (f.q)}
			<details>
				<summary>{f.q}</summary>
				<p>{f.a}</p>
			</details>
		{/each}
	</section>
</main>

<nav class="map" class:show={here >= 0} aria-label="Percorso">
	<span class="where">{here >= 0 ? MAP[here][1] : ''}</span>
	<div class="segs">
		{#each MAP as m, i (m[0])}
			<a href="#{m[0]}" class="seg" class:done={i < here} class:on={i === here} class:gap={i === 4} aria-label={m[1]} title={m[1]}></a>
		{/each}
	</div>
	<span class="count mono">{here + 1}/{MAP.length}</span>
</nav>

<footer class="outro">
	<h2>In una schermata</h2>
	<p>La sintesi riprende l'intero percorso in una sola vista, da usare a schermo intero. Gli esempi qui sono semplificati; parametri, misure e dimostrazioni sono nella tesi.</p>
	<a class="primary" href={resolve('/sintesi')}>Apri la sintesi</a>
	<p class="credit">Fatto da <a href="https://giorgiobrux.eu" target="_blank" rel="noopener">Giorgio Brullo</a></p>
</footer>

<style>
	.hero{min-height:calc(100vh - 64px);max-width:1180px;margin:0 auto;padding:0 32px;display:flex;flex-direction:column;justify-content:center}
	h1{font-size:clamp(42px,7vw,86px);letter-spacing:-2.5px;line-height:1.02;font-weight:700;max-width:13em}
	.lead{font-size:clamp(19px,2.2vw,24px);line-height:1.55;color:var(--secondary);max-width:32em;margin-top:26px}
	.cta{display:flex;flex-wrap:wrap;gap:12px;margin-top:34px}
	.cta a,.outro a.primary{display:inline-flex;align-items:center;min-height:44px;padding:10px 20px;border-radius:22px;background:var(--subtle);text-decoration:none;font-weight:550;font-size:15px}
	.cta a.primary,.outro a.primary{background:var(--accent);color:#fff}
	.part{max-width:760px;margin:0 auto;padding:0 32px;min-height:calc(100vh - 64px);display:grid;place-content:center;text-align:center}
	.part-label{font-size:13px;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);font-weight:600}
	.part-text{font-size:clamp(22px,2.6vw,30px);line-height:1.4;margin-top:14px}
	.faq{max-width:760px;margin:0 auto;padding:24vh 32px 4vh}
	.faq h2{font-size:clamp(32px,4.5vw,50px);letter-spacing:-1.2px;margin-bottom:28px}
	.faq details{border-top:1px solid var(--line);padding:18px 0}
	.faq details:last-of-type{border-bottom:1px solid var(--line)}
	.faq summary{cursor:pointer;font-size:19px;font-weight:600;list-style:none;display:flex;justify-content:space-between;gap:16px}
	.faq summary::after{content:'+';font-family:var(--mono);color:var(--accent);transition:transform .2s}
	.faq details[open] summary::after{transform:rotate(45deg)}
	.faq summary::-webkit-details-marker{display:none}
	.faq p{font-size:18px;line-height:1.6;color:var(--secondary);margin-top:10px}
	.outro{max-width:720px;margin:0 auto;padding:16vh 32px 10vh;display:grid;gap:18px;justify-items:start}
	.outro h2{font-size:clamp(28px,4vw,40px);letter-spacing:-1px}
	.outro p{font-size:18px;color:var(--secondary);line-height:1.6}
	.credit{font-family:var(--sans)!important;font-size:13px!important;margin-top:30px}
	.credit a{color:var(--secondary)}
	.map{position:fixed;left:50%;bottom:18px;transform:translate(-50%,20px);opacity:0;pointer-events:none;z-index:30;display:flex;align-items:center;gap:14px;padding:9px 16px;border-radius:999px;background:color-mix(in srgb,var(--panel) 88%,transparent);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border:1px solid var(--line);box-shadow:var(--shadow);transition:opacity .4s ease,transform .4s ease}
	.map.show{opacity:1;transform:translate(-50%,0);pointer-events:auto}
	.where{font-size:13px;font-weight:600;min-width:84px}
	.segs{display:flex;gap:4px}
	.seg{width:18px;height:5px;border-radius:3px;background:var(--line);transition:background .3s,width .3s}
	.seg.gap{margin-left:8px}
	.seg.done{background:color-mix(in srgb,var(--accent) 45%,var(--line))}
	.seg.on{background:var(--accent);width:30px}
	.count{font-size:12px;color:var(--secondary)}
	@media (max-width:979px){.map{display:none}}
	@media (max-width:760px){.hero{padding:0 20px}.part,.faq{padding-left:20px;padding-right:20px}.outro{padding:10vh 20px}}
</style>
