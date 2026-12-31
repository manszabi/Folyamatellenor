# Folyamat-ellenőr: leírás

Szabolcs Mandli · 2026. december 29.

A program pontozza, ami a gépen fut, ami magától indul rajta, és amit korábban parancsként kiadtak. Az eredményt weblapon mutatja. Semmit nem állít le és nem töröl.

A szabályok zöme a [SigmaHQ](https://github.com/SigmaHQ/sigma) nyílt projektből jön, amelyen ma is dolgoznak. A program hetente megnézi, van-e belőlük új kiadás. A saját, kisebb szabálykészlete viszont nem frissül magától.

## Honnan jönnek a szabályok

A pontszám öt forrásból áll össze. Négyet mások tartanak karban, és ezek maguktól frissülnek a gépeden.

| Forrás | Mit ad | Ki tartja karban | Mikor frissül nálad |
| --- | --- | --- | --- |
| SigmaHQ Core csomag | 503 felismerő szabály | nyílt közösség, hét karbantartóval | hetente megnézi, van-e új kiadás |
| VirusTotal | a vírusirtók véleménye a fájlról | a vírusirtók gyártói | minden futáskor, a tiszta eredményt két hétig megjegyzi |
| Gemma 4 modell, az Ollama futtatja | elolvassa a szkripteket, és magyaráz | Google és Ollama | a modellt minden futáskor, magát az Ollamát havonta nézi meg |
| Windows | digitális aláírások, indítópultok | Microsoft | a Windows frissítéseivel |
| A program saját része | 20 parancsminta, a nevek, helyek, aláírások és DLL-ek ellenőrzése | senki, Claude írta 2026. december 28-án | nem frissül magától |

A Sigma nyílt szabályformátum, Florian Roth adta ki 2017-ben. Egy szabály egy támadási fogást ír le, például azt, hogy egy Word- vagy Excel-fájl parancssort indít.

A program a Core csomagot használja. Ebbe csak magas és kritikus szintű szabály kerül, amely legalább féléves, és amelyre nem jeleztek téves riasztást. Az 1377 szabályból 558 szól Windowson indított programokról, és ebből 503 dönthető el abból, amit a program lát.

Az 503 szabályon 126 szerző neve szerepel, és 352-nek van szerzője a Nextron Systems biztonsági cégnél. A szabályok a [DRL 1.1 licenc](https://github.com/SigmaHQ/Detection-Rule-License) szerint szabadon használhatók, ha a program kiírja a szerzőt. Ezért látod a nevüket a találatok részleteinél.

## Mennyire karbantartottak

A SigmaHQ-n folyamatosan dolgoznak. Az elmúlt 12 hónapban több mint száz ember módosítása került be, a legutóbbi 2026. december 22-én. Kiadott csomag viszont július 9. óta nem jelent meg. 2023 augusztusa óta ez a leghosszabb szünet.

Ez a programot alig érinti. Az 503 szabályából 34-et javítottak azóta, új szabály nem került közéjük. A mai állapottal a program ugyanabba a sávba sorolt 62 hétköznapi és 40 támadó parancsot, mint a júliusi csomaggal.

A SigmaHQ minden módosítást lefuttat tiszta Windowsok naplóin, hogy kiderüljön, riaszt-e tévesen.

A program saját részét senki nem frissíti magától. Akkor kell hozzányúlni, ha sok a téves riasztás, vagy új trükk jelenik meg.

## Hogyan lesz belőlük pontszám

Minden gyanús jel pontot ér, az összeg legfeljebb 100. A weblapon minden pontnál ott van, miért járt.

| Összeg | Mit jelent |
| --- | --- |
| 10 alatt | rendben |
| 10–29 | apróság |
| 30–59 | érdemes ránézned |
| 60-tól | foglalkozz vele |

A fontosabb jelek és a pontjaik:

| Jel | Pont |
| --- | --- |
| Legalább 5 vírusirtó jelzi a VirusTotalon | +80 |
| Kritikus Sigma-szabály illik rá | +75 |
| Magas szintű Sigma-szabály illik rá | +45 |
| Rendszerprogramnak vagy dokumentumnak álcázza magát | +50 vagy +60 |
| Saját minta, például elrejtett kód vagy álcaptchás parancs | többnyire +45 vagy +60 |
| Az AI ártó műveletet talál egy szkript kódjában | +10-től +30-ig, összesen legfeljebb 50 |
| Gyenge jel: nincs aláírva, magától indul, egy hétnél frissebb | általában +10 egyenként |
| A VirusTotalon tiszta, és legalább 30 napja ismerik | a gyenge jelek pontja az ötödére csökken |
| Az AI hétköznapi magyarázatot talál rá | a 60 alatti összeg legfeljebb a felére csökken |

Ha csak gyenge jelek vannak, azok együtt sem érhetnek 50-nél többet. Kivétel az ideiglenes mappából futó program. Az AI egyedül semmit nem tehet pirossá, és a 60 fölötti pontszámot nem csökkentheti.

## Indítás és használat

Windows 11 és legalább 3.11-es [Python](https://www.python.org/downloads/) kell hozzá. A Python telepítőjének első ablakában pipáld be az „Add python.exe to PATH” sort.

1. Kattints duplán a `folyamat_ellenor.bat` fájlra a Letöltések mappában, és engedélyezd a rendszergazdai kérést.
2. Várd meg az öt lépést. Az első futás jóval hosszabb, mert letölti az Ollamát és az AI-modellt (együtt kb. 9 GB, és legalább 15 GB szabad hely kell hozzá), a szabályokat meg egy kis Python-csomagot, és az AI minden szkriptet először olvas. Később gyorsabb, mert az AI csak azt nézi meg újra, ami változott. A magyarázatait legfeljebb 30 napig jegyzi meg.
3. A végén megnyílik a weblap. Az ablakban a program ezután még megkérdezi a VirusTotalt a többi fájlról, hogy a következő futáskor már az is számítson. Ezt nem kell megvárnod, az ablakot bármikor bezárhatod. A jelentések a program mellett maradnak, a nevük `folyamat_jelentes_` és a dátum. Személyes adat is van bennük, ezért a `.gitignore` kihagyja őket a feltöltésből.

A kapcsolókat a parancsikon Cél mezőjében, a `.bat` után írhatod be:

| Kapcsoló | Mit csinál |
| --- | --- |
| `--modell gemma4:12b` | nagyobb, pontosabb AI-modellt használ |
| `--ai claude` | az Ollama helyett a Claude magyaráz, az `ANTHROPIC_API_KEY` változóban megadott kulccsal |
| `--ai none` | AI nélkül fut, csak a szabályok döntenek |
| `--nincs-vt` | kihagyja a VirusTotalt |
| `--nincs-telepites` | semmit nem tölt le és nem frissít |
| `--nincs-bongeszo` | nem nyitja meg a weblapot |

## Milyen adat hagyja el a gépet

Fájl, szkript és parancs nem megy ki a gépedről, az AI is helyben fut. Kivétel, ha az `--ai claude` kapcsolót választod, akkor az Anthropic kapja meg, amit az AI-nak olvasnia kell.

| Hová | Mi megy ki |
| --- | --- |
| VirusTotal | a fájlok ujjlenyomata (SHA-256), maga a fájl nem |
| Névkiszolgáló (DNS) | azok a külső IP-címek, amelyekhez a programjaid csatlakoznak, hogy látszódjon a nevük |
| GitHub, Ollama, Python-csomagtár | semmi, onnan csak letölt |

Az ingyenes VirusTotal-kulcs napi 500 és percenként 4 kérdést enged, és üzleti célra nem használható.

A VirusTotal-kulcsod a `%LOCALAPPDATA%\folyamat_ellenor` mappában van, titkosítatlanul. A megjegyzett eredmények rendszergazdaként futtatva a `C:\Program Files\folyamat_ellenor` mappába kerülnek, hogy más program ne írhassa át őket, különben a kulcs mellé. Mindkét mappát bármikor törölheted. A program ilyenkor elölről kezdi, és újra bekéri a kulcsot.

## Mit nem tud

- Nem véd folyamatosan. Pillanatképet készít, a Norton dolgát nem veszi át.
- Nem látja, amit egy rootkit a Windows magjából elrejt.
- Az AI tévedhet, ezért a pontokat nézd, ne csak a szövegét.
- A 2. kiadás 2026. december 28-án készült, és addig csak szimulált Windowson futott.
