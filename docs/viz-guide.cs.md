# Návod: webová mapa firmwaru (`csnug viz`)

Stránka ukazuje jeden build CircuitPythonu: kde leží každý bajt flash a RAM,
proč ho linker do firmwaru vzal a co by šlo ušetřit nebo zrychlit. Je to jeden
soubor HTML, funguje offline a jde poslat dál.

## Jak ji vytvořit

```
csnug viz feather_m0_express:pt_BR                 # aktuální stav pracovního stromu
csnug viz feather_m0_express:pt_BR@main            # konkrétní commit nebo větev
csnug viz feather_m0_express:pt_BR --diff feather_m0_express:pt_BR@main   # co se změnilo proti main
csnug viz adafruit_feather_esp32s3_nopsram -o s3.html
```

Bez `-o` se stránka uloží vedle databáze buildu (`viz.html`, s porovnáním
`viz-diff.html`) a příkaz vypíše cestu. Build se postaví jen jednou, další
volání vezme výsledek z cache.

## Hlavička

- **Název a commit** buildu. S `--diff` je vedle i commit, se kterým se porovnává.
- **Dlaždice paměti.** FLASH a RAM; na ESP místo RAM IRAM, DRAM a RTC. Velké
  číslo je celkové obsazení. Při porovnání je pod ním změna: červená znamená,
  že paměť přibyla, zelená, že ubyla.

## Záložky

| Záložka | K čemu je |
|---|---|
| **Map** | Mapa firmwaru: obdélníky podle velikosti, klikání, barvy, hledání. |
| **Leads** | Nálezy seřazené podle odhadované úspory (stejné jako `csnug insights`). |
| **Modules** | Python moduly a kolik stojí. |
| **Flags** | Ceník přepínačů `CIRCUITPY_*`. Zobrazí se jen tehdy, když u buildu proběhlo `csnug flags`. |
| **Changes** | Jen s `--diff`: seznam změněných symbolů. |
| **Table** | 500 největších symbolů ve zvolené oblasti paměti. |

Řádek tabulky, na který jde kliknout (podbarví se pod myší), přepne na mapu a
ukáže v ní příslušné symboly.

## Mapa (Map)

### Ovládání nad mapou

- **By file / What goes with what.** Dva pohledy na stejná data:
  - *By file* skládá obdélníky podle adresářů a souborů zdrojáku. Odpovídá
    na otázku „kde v kódu jsou bajty“.
  - *What goes with what* skládá obdélníky podle toho, co na čem visí.
    Obdélník funkce obsahuje všechno, co linker zahodí, když tu funkci nikdo
    nebude používat. Odpovídá na otázku „co odejde, když odstraním X“. Mapa se
    sama otevře o pár úrovní níž (vektorová tabulka → reset → main), protože
    ty horní drží skoro všechno.
- **flash / ram** (na ESP **flash / iram / dram / rtc**): zvolená oblast paměti.
- **Color:** co znamená barva obdélníku, viz níže.
- **Highlight symbols or files:** hledání. Od tří znaků zvýrazní všechny
  symboly, jejichž jméno nebo cesta souboru obsahuje zadaný text, ostatní
  ztmaví a mapu přiblíží na nejmenší skupinu, která všechny shody obsahuje.
  Vedle se ukáže počet shod a součet bajtů; „clear“ zvýraznění zruší. Když
  vyberete konkrétní jméno z nabídky, otevře se jeho karta.
- Jen při porovnání (`--diff`):
  - **ignore ±N B** skryje drobné změny (výchozí 4 B). Takové posuny vznikají
    zarovnáním a přeskládáním literálů, ne skutečnou změnou kódu.
  - **size by change**: velikost obdélníku odpovídá velikosti změny, ne
    velikosti symbolu. Zůstanou jen změněné symboly a hned je vidět, co se
    změnilo nejvíc.

### Pohyb v mapě

- **Klik na skupinu** (adresář, soubor, funkce s podřízenými) mapu přiblíží.
- **Klik na symbol** otevře vpravo jeho kartu.
- **Drobečková navigace** nad mapou vrací o úrovně výš. Poslední položka
  ukazuje velikost aktuální skupiny, v diffu i její změnu.
- **Najetí myší** ukáže velikost, podíl na oblasti a soubor a řádek. U
  funkcí navíc to, co s nimi odejde, a počet větvení, smyček a velikost rámce
  zásobníku.

### Barvy (Color)

| Režim | Co znamená barva |
|---|---|
| **group** | Rozlišuje skupiny na aktuální úrovni. Barva sama nic neznamená, jen pomáhá odlišit sousedy. Legenda pod mapou je pojmenuje. |
| **change** | Jen při porovnání. Modrá: zmenšilo se; červená: zvětšilo se; tři odstíny pro do 128 B, 128 B až 1 KB a nad 1 KB. Šedá: beze změny (v rámci prahu). |
| **speed** | Podezření na pomalý kód: **červená** – volání knihovní aritmetiky (softwarový float, dělení, 64bitové operace) ve smyčce funkce; **růžová** – taková aritmetika ve funkci, kterou její volající volá ze smyčky; **oranžová** – rámec zásobníku 512 B a víc; **fialová** – 60 a víc větvení nebo 8 a víc smyček. Skupina má barvu nejhoršího, co obsahuje. |
| **flags** | Kód, který drží objekt Python modulu, obarvený podle toho, kolik ušetří vypnutí přepínače modulu: do 1 KB, 1–5 KB, nad 5 KB. Jen když proběhlo `csnug flags`. |
| **iram** | Jen ESP, v oblasti iram: funkce v IRAM, které volá jen kód z flash, takže by mohly bydlet ve flash. Skupina je tím tmavší, čím větší podíl jejích bajtů tvoří. |

## Karta symbolu (vpravo)

Nahoře jsou základní údaje:

- **size**: kolik bajtů zabírá symbol sám. Při porovnání je v závorce změna.
- **retained / goes with it**: kolik bajtů zmizí, když tento symbol nikdo
  nebude potřebovat: on sám a všechno, co drží jen on. Je to spodní odhad,
  viz „Jak číslům věřit“.
- **kind**: `func` je funkce; `object` jsou data (tabulky, struktury);
  `anon` jsou data bez jména (řetězce, tabulky skoků, literály); `abs` je
  funkce v ROM čipu (ESP), která ve flash nezabírá nic. Za tečkou je sekce,
  ve které symbol leží (`.text`, `.rodata`, `.flash.text`, `.iram0.text`…).
- **source**: soubor a řádek. Odkaz vede na GitHub přesně na commit buildu,
  u submodulů do jejich repozitáře na jejich commit.
- **speed**: počet podmíněných větvení, smyček, velikost rámce zásobníku a
  volání knihovní aritmetiky (kolik z nich ve smyčce). Případně odkaz na
  funkci, která tuto funkci volá ze smyčky.
- **flag**: se kterým přepínačem symbol odejde a kolik přepínač ušetří.
- **IRAM**: na ESP, když jde o kandidáta na přesun do flash.

Pod nimi jsou seznamy:

- **Highlight what goes with it**: zvýrazní v mapě všechno, co s
  symbolem odejde.
- **Bytes by source line**: které řádky zdrojáku vygenerovaly nejvíc kódu
  (i z vložených funkcí). Užitečné u velkých funkcí: ukáže makro nebo vložený
  pomocník, který kód nafukuje.
- **Inlined into it**: které funkce kompilátor do této funkce vložil a kolik
  bajtů tam zabírají, s řádkem, odkud se volají.
- **Why it is linked**: řetěz odkazů od kořene (vektorové tabulky, startu,
  tabulky modulů) k tomuto symbolu. Nejkratší cesta, ne jediná.
- **Referenced by / References**: kdo na symbol odkazuje a na co odkazuje on.
  `call` je volání, `ref` je adresa (ukazatel v tabulce, callback, data).
- **Goes with it**: symboly, které drží přímo tento symbol, seřazené podle
  toho, co drží ony.

Všechna jména v seznamech jsou odkazy na jejich kartu.

## Zvláštní jména

| Jméno | Význam |
|---|---|
| `[anon 0x… N B text: "…"]` | Řetězec nebo data bez jména; v náhledu je začátek obsahu. |
| `[jump table in F]` | Tabulka skoků příkazu `switch` ve funkci F. |
| `[literal in F]` | Konstanta nebo adresa, kterou načítá jen funkce F. |
| `[gaps]` | Výplň mezi symboly (zarovnání). |
| `X (itself)` | V pohledu „What goes with what“ vlastní bajty X, na rozdíl od toho, co visí pod ním. |
| `X (removed)` | Při porovnání symbol, který v novém buildu není. Má nulovou velikost, nese jen změnu; klik ukáže, kolik měl. |
| `…$constprop$0`, `.isra`, `.part` | Kopie funkce, kterou kompilátor upravil (dosadil konstantu, rozdělil). V porovnání se počítá jako původní funkce. |
| `<build>/…` | Soubory generované buildem (qstr, překlady, tabulky pinů). |
| `<toolchain>/…` | Kód z knihoven kompilátoru (libgcc, newlib). |

## Leads (nálezy)

Tabulka **Flash** jsou kandidáti na úsporu:

- **expected**: odhad přepočtený podle toho, jak tatáž metoda dopadla v
  minulých měřeních (nikdy víc než estimate).
- **estimate**: surový odhad metody.
- **method**:
  - `dupe`: stejné nebo podobné funkce či data, které jde sloučit;
  - `inline`: funkce vložená na mnoha místech, kterou by šlo nechat jako
    jedno volání;
  - `refcost`: hodně adres na podobné objekty (například hlášky), kde by
    šlo použít levnější odkaz, třeba index.
- **lead**: co nález je. V hranatých závorkách je stav z evidence, například
  `[measured 92 B]` (vyzkoušeno, ušetřilo 92 B). Zamítnuté a hotové nálezy
  se nezobrazují.
- **next**: příkaz `csnug lead SPEC ID`, který vypíše všechno potřebné k
  posouzení (zdroják, volající, rozdíl mezi duplicitami, historii metody).

Další tabulky ukazují největší statické objekty v RAM, knihovní aritmetiku
ve smyčkách, rámce zásobníku od 1 KB a na ESP kandidáty na přesun z IRAM
podle komponent.

## Modules

Jeden řádek na Python modul (objekt modulu, například `math_module`):

- **retained**: co zmizí, když objekt modulu nikdo nepoužívá (jeho funkce,
  typy, tabulky a kód, který používá jen on).
- **+ strings**: k tomu qstr a hlášky, které používá jen tento kód.
- **flag off saves**: skutečná úspora po vypnutí přepínače modulu, změřená
  buildem (`csnug flags`).
- **share**: podíl na flash.

Skutečná úspora bývá vyšší než odhad, protože přepínač odstraní i kód za
`#if` v jiných souborech. Příklad z feather_m0 pt_BR: math 7 276 / 7 485 /
7 512 B.

## Flags

Ceník přepínačů: kolik ušetří vypnutí každého zapnutého `CIRCUITPY_*` (flash,
RAM, na ESP po oblastech). Záporné číslo znamená, že přepínač je optimalizace
a jeho vypnutí firmware zvětší. Druhá tabulka obsahuje přepínače, které se
samy vypnout nedají, s první chybou buildu. To je buď závislost (potřebuje je
jiný modul nebo jádro), nebo chybějící `#if` v cizím kódu.

## Changes (jen s `--diff`)

Pro každou oblast paměti je tu celková změna a seznam změněných symbolů od
největší změny. U symbolu je stará a nová velikost a značka `added` nebo
`removed`. Změny pod prahem z mapy se skryjí a nad tabulkou je uvedeno kolik.
Klik na řádek najde symbol v mapě.

## Jak číslům věřit

- **Velikosti a změny jsou přesné**: jsou přečtené z hotového firmwaru.
  Diagnostický build je bajt po bajtu shodný s normálním.
- **retained** je spodní odhad. U celého modulu sedí na 85–97 %, ale
  nevidí kód za `#if` v jiných souborech. Skutečnou cenu dá `csnug flags`.
- **Odhady v Leads** jsou horní meze. Inline odhady bývají 3–5× vyšší než
  skutečnost (proto je expected nižší). Každou úsporu je potřeba potvrdit
  buildem: `csnug try` nebo ruční build a `csnug matrix`.
- **speed** je statický rozbor, ne měření času. „Ve smyčce“ neříká, kolikrát
  smyčka běží, a volání přes ukazatele (metody typů v Pythonu) graf nevidí.
- **iram** je seznam k posouzení: kód, který za běhu vypíná flash cache
  (`spi_flash`), musí v IRAM zůstat.

## Typické postupy

**Hledám, co ušetřit.** Leads → první řádky → `csnug lead SPEC ID` →
vyzkoušet `csnug try`. Případně Modules / Flags pro velké celky, které deska
nepotřebuje.

**Co udělal PR.** `csnug viz BOARD:LANG@pr:N --diff BOARD:LANG@main`, barva
change, zapnout size by change, záložka Changes.

**Proč je X ve firmwaru.** Napsat X do hledání, otevřít kartu, číst „Why it
is linked“ a „Referenced by“. V pohledu „What goes with what“ je vidět, pod
čím visí.

**Kde je pomalý kód.** Color: speed, přiblížit červená a růžová místa, v
kartě „Bytes by source line“ a odkaz na zdroják.

**ESP: plná IRAM.** Oblast iram, Color: iram, tmavé skupiny; seznam v Leads.
Přesun potvrdit buildem a `csnug diff --mem iram`.
