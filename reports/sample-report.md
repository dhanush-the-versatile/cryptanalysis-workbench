# Cryptanalysis Report — Classical Ciphers
*Generated: 2026-08-31 10:41 · Author: Amara*

This report follows the assignment steps: (1) a random plaintext of more than 200 words was selected, (2) it was encrypted with two or more classical algorithms (excluding the Caesar cipher), (3) each ciphertext was subjected to cryptanalysis — frequency analysis, index of coincidence, chi-squared testing, entropy measurement, Kasiski examination, the Friedman test, a statistical cipher identifier and automated key-recovery attacks — and (4) the findings are discussed below. All statistics were produced by the accompanying Python engine; results can be cross-checked with CrypTool (https://www.cryptool.org) or dCode.

## Step 1 — Selected Plaintext
**Word count:** 221 (requirement: > 200) · **Letters (A–Z):** 1109

Plaintext reference statistics: IC = 0.0698, chi-squared vs English = 54.8, entropy = 4.092 bits/letter.

```text
Travellers who cross the high mountain pass often stop at the small inn to rest and share their stories. Local fishermen say the best catch comes just after the tide turns beneath the tall white cliffs. Explorers mapped the winding river for hundreds of miles before reaching the great waterfall in the south. The carpenter measured each plank twice before cutting it to build the frame of the new barn. A flock of white birds circled the harbour before settling on the roofs of the fishing huts. The museum unveiled a remarkable collection of ancient coins discovered during the excavation of the ruined fortress. Rain fell softly on the greenhouse roof while the botanist sorted seeds from her latest expedition. Craftsmen in the old quarter still weave carpets using patterns handed down through many generations. The observatory on the hill gives visitors a clear view of the night sky far from the city lights. The orchestra rehearsed late into the night preparing for the grand concert planned for the spring festival. Farmers in the northern valley planted their fields early this year since the winter rains had softened the ground. Autumn leaves drifted across the courtyard as the students hurried between their morning classes. A sudden storm swept across the plain and forced the shepherds to gather their flocks before nightfall.
```

## Step 2 — Encryption
| # | Cipher | Family | Key used |
|---|--------|--------|----------|
| 1 | Vigenère cipher | polyalphabetic substitution | `RAVEN` |
| 2 | Rail Fence cipher | transposition | `4` |
| 3 | Monoalphabetic substitution | monoalphabetic substitution | `DKRFGHWOTCBJQLAVPZMNYXIEUS` |

### Ciphertext 1: Vigenère cipher
```text
KRVZR CLZVF NHJGE FSNXU VHDKU DOPRG RIITN JSJJG VNNXB GAOXU VSHEY CIIRG FRZW
G RNYWU RRZXU VIMWG FRDIF COXEY WINLR IMZRF RYOLR SENXP RTXLP FMZWW LSOES KE
MXU VTDHR KUMRF SEIIN KHOLR KAGPJ YIOIP CIAJF VXKPB IEMWZ RPKIQ KHZAV EDDRT 
IIQIE WOMLH EDMIQ JOAQV CENFR WOMIE VAXLV EGOLR XRZEG NAOIE WAGPV ETCIF FUOL
G YEXEE GEIXR IMZEF LRZHR RCCTY RNFXJ ZCZFR WOMIP LTOMA XIOXB SUDPQ KHZJE RM
ZSS KHZRR NBVVA RFGSP BOAAU ZTZFV IDNGV ICGIQ KHZLN IBJYE SEASE VSZXG CIIKB 
ETCIE FOAWB WTCIS ZSCMA XHPXF KHZQH JEPQH EVZMY VDVVR DAMON SLZGB CLZGG ZOIS
S RNXMR ETXSV ESYMF TOQIE VDYYE ZNBXU VESGN MAOMB EOAXU VRPMA VDASE KRZWF IA
DRS VLGWB WTGCB ETCIT IEZRU FUNIE FOAAU ZLZXU VBJXN EINXF FROIQ JEZHF WRJQU 
VRGEG VSOIK GEYMG ZOIGE RFOWZ VNDRG YEJPQ HUVVG VRNXV CLRIN MEXEE GEOWH JIIK
C RTOIE ESCEA UEYHB NNOLE FUBLZ RNTKR EEMEG ZOIWG YEJFF VRQEG FRTSA KHZLV CL
BMI VSQMF ZTJVF RCGIN IVDIJ FFOLR EIBLG JKTJN IFMSZ KHZGV KYGMT YTNXU VOMGU 
VSOVN IECIN ISZHY RTZMA KOOLR EIBLG GRZTN IIIKS FROLR XRVRQ TOIGR ITKPN ENZH
S FROLR JPMMA XFZWG ZVVPS RRHIE JIIXU VNJVG YEMRI RLGIL GLVRG VDOLR ZRAMR CD
NIN ILTXU ZSTIN ISDRP VTCIJ ZNOIE IADRF YAYWB WTZRR UTCIT IOPRQ RUOYZ ELZEI 
VSYVV WTZHN TRJWF KHZGB LROCN IDVWG YENXH UEIXF YUMVV VDWIG NEZRG YEDVZ FRIM
A XCGEF JENEF LDYIA JTJVZ JWZTG RCMSF JTCIC CADRN EDASE TEYXU VSCIC YEMHF KO
BEG YEMXU VIMJY FCFWO VFJVR EIBLG WAGP
```

### Ciphertext 2: Rail Fence cipher
```text
TLOTH ASSTL ONESS FMTTC UEINA TIFLM TDVHD LOCHT FTTAE UCKBC GUEOE AOECD REEG
R FSUMU EAECF NSVUH VOUOS ETHNR IBSES ESDCM HUSER STHDR AENBT TLVRA OIYOI HO
TEL TIEGE CTEHN IRNRV PDFEH RTTNO DOTAI CHTSU HDERN SDOPS LDDES HIKRT RLEHC 
SHGMT ISONT THALT RADRT RTELL IREYH SCHOJ STRTD RSETE AHTIF POSAD HNIIE RUES
I EFRAH TEAWR ANHUH CRTRS RAHNT EEEUN IBIHF EFNWN FKFTB SIETA BBFST NOEOO TI
HHT EUMNL DMRLC ETOAE TNDOE DRTEA ANFRI FRSRF LFLTE EHEOH LEOIT TDDFH RETEI 
NRSET EQART WAAPU IATSA DOHOM NNROS OSAON HLGSI OSERW FNGKF RMCTG TERSR HADA
N ONGRP NFHGD ORPND TEIGT VAMIT OTNAY LETRI SATIA SEHNE ISSFE TRUUU EVRFA RT
ERY ATTDS UEBEN IMIGS EUDTR ETOSP ANFET HPDTT EERCS OEHFA ERWRS EIONN AFEOA 
EMINE TSAHI OIOAS ENAEE ACMST FTEEU BNHHL WELSX RRPEE INRRO NROMS EEEIG GEAE
L IEOTE PNMAE EPAWC FRTIT OLTRM TEBRL CWIID RLHHO ROETI NHOSH FIGSH SUVIA EK
BOL INNIC IICRD IGECT OTEND TEANL OYNGE OSOWE HTNSR SERML TEPTO ATNNO DREIL 
VCESN PENNE WTUHY EAITE EVROE IIEST ALVET EHSAF TEYIS HCEAE RETIT EHPAI OTRN
N ELNFR SRFSA FESHN HRLEA THIED RYSEI CEIRA HDTNH GNAML EDTDO SCUAD HSETR IE
WTE ONCAS SESMW ARTEI AOCHS HROAR HFOBF NGALV SOHUP TPSNS HERCH SBTEA HTETL 
CEEPW GFDFB RNRTL SHEED LIOTT DAHAO HRCEU RLTFE NTEER ALOCO SENXI HERIS ORUF
T AOEOA XIFIL TLETG RDNGG THRYH VICIH TRHLT HRSEH TRRAC AOPEL REELN ELLYN WR
AEE DNSES ORENR THRLA NSCHN REEGT LEIL
```

### Ciphertext 3: Monoalphabetic substitution
```text
NZDXG JJGZM IOARZ AMMNO GOTWO QAYLN DTLVD MMAHN GLMNA VDNNO GMQDJ JTLLN AZGM
N DLFMO DZGNO GTZMN AZTGM JARDJ HTMOG ZQGLM DUNOG KGMNR DNROR AQGMC YMNDH NG
ZNO GNTFG NYZLM KGLGD NONOG NDJJI OTNGR JTHHM GEVJA ZGZMQ DVVGF NOGIT LFTLW 
ZTXGZ HAZOY LFZGF MAHQT JGMKG HAZGZ GDROT LWNOG WZGDN IDNGZ HDJJT LNOGM AYNO
N OGRDZ VGLNG ZQGDM YZGFG DROVJ DLBNI TRGKG HAZGR YNNTL WTNNA KYTJF NOGHZ DQ
GAH NOGLG IKDZL DHJAR BAHIO TNGKT ZFMRT ZRJGF NOGOD ZKAYZ KGHAZ GMGNN JTLWA 
LNOGZ AAHMA HNOGH TMOTL WOYNM NOGQY MGYQY LXGTJ GFDZG QDZBD KJGRA JJGRN TALA
H DLRTG LNRAT LMFTM RAXGZ GFFYZ TLWNO GGERD XDNTA LAHNO GZYTL GFHAZ NZGMM ZD
TLH GJJMA HNJUA LNOGW ZGGLO AYMGZ AAHIO TJGNO GKAND LTMNM AZNGF MGGFM HZAQO 
GZJDN GMNGE VGFTN TALRZ DHNMQ GLTLN OGAJF PYDZN GZMNT JJIGD XGRDZ VGNMY MTLW
V DNNGZ LMODL FGFFA ILNOZ AYWOQ DLUWG LGZDN TALMN OGAKM GZXDN AZUAL NOGOT JJ
WTX GMXTM TNAZM DRJGD ZXTGI AHNOG LTWON MBUHD ZHZAQ NOGRT NUJTW ONMNO GAZRO 
GMNZD ZGOGD ZMGFJ DNGTL NANOG LTWON VZGVD ZTLWH AZNOG WZDLF RALRG ZNVJD LLGF
H AZNOG MVZTL WHGMN TXDJH DZQGZ MTLNO GLAZN OGZLX DJJGU VJDLN GFNOG TZHTG JF
MGD ZJUNO TMUGD ZMTLR GNOGI TLNGZ ZDTLM ODFMA HNGLG FNOGW ZAYLF DYNYQ LJGDX 
GMFZT HNGFD RZAMM NOGRA YZNUD ZFDMN OGMNY FGLNM OYZZT GFKGN IGGLN OGTZQ AZLT
L WRJDM MGMDM YFFGL MNAZQ MIGVN DRZAM MNOGV JDTLD LFHAZ RGFNO GMOGV OGZFM NA
WDN OGZNO GTZHJ ARBMK GHAZG LTWON HDJJ
```

## Step 3 — Cryptanalysis

### 3.1 Vigenère cipher

**Summary statistics**

| Measure | Value | English reference |
|---------|-------|-------------------|
| Index of coincidence | 0.0454 | ≈ 0.0667 |
| Chi-squared vs English | 6155.4 | ≈ 25 (df) |
| Shannon entropy (bits/letter) | 4.566 | ≈ 4.1 |
| Friedman key-length estimate | 4.07 | 1 for mono/transposition |

**Letter frequency analysis** (sorted by ciphertext count)

| Letter | Count | Ciphertext % | English % |
|--------|-------|--------------|-----------|
| I | 88 | 7.93 | 6.97 |
| R | 85 | 7.67 | 5.99 |
| E | 83 | 7.48 | 12.70 |
| V | 66 | 5.95 | 0.98 |
| Z | 58 | 5.23 | 0.07 |
| G | 56 | 5.05 | 2.02 |
| F | 50 | 4.51 | 2.23 |
| N | 47 | 4.24 | 6.75 |
| O | 47 | 4.24 | 7.51 |
| M | 40 | 3.61 | 2.41 |
| S | 40 | 3.61 | 6.33 |
| T | 38 | 3.43 | 9.06 |
| X | 38 | 3.43 | 0.15 |
| L | 37 | 3.34 | 4.03 |
| A | 35 | 3.16 | 8.17 |
| C | 35 | 3.16 | 2.78 |
| J | 33 | 2.98 | 0.15 |
| Y | 32 | 2.88 | 1.97 |
| U | 30 | 2.71 | 2.76 |
| W | 30 | 2.71 | 2.36 |
| H | 28 | 2.52 | 6.09 |
| K | 27 | 2.44 | 0.77 |
| D | 26 | 2.34 | 4.25 |
| B | 23 | 2.07 | 1.49 |
| P | 21 | 1.89 | 1.93 |
| Q | 16 | 1.44 | 0.10 |

**Most frequent trigrams:** XUV (11), OLR (8), KHZ (8), TCI (7), GYE (7), MAX (4), INI (4), UVS (3)

**Kasiski examination:** 109 repeated trigrams found; most common distance factors: 5 (×148), 2 (×79), 10 (×69), 3 (×55), 15 (×50), 4 (×37).

**Cipher identification (statistical, NCID-style)**

| Rank | Hypothesis | Confidence | Evidence |
|------|-----------|------------|----------|
| 1 | polyalphabetic substitution (e.g. Vigenère) | 0.85 | IC 0.0454 is flattened toward random (0.0385) — several alphabets are in use (chi-squared 6155) |

**Automated attack**

- Attack chosen from the identifier's verdict: `vigenere`
- Recovered key: `RAVEN`
- Recovery accuracy vs original plaintext: **100.0%**
- Recovered plaintext (first 400 letters):
```text
TRAVELLERSWHOCROSSTHEHIGHMOUNTAINPASSOFTENSTOPATTHESMALLINNTORESTANDSHARETHE
IRSTORIESLOCALFISHERMENSAYTHEBESTCATCHCOMESJUSTAFTERTHETIDETURNSBENEATHTHETA
LLWHITECLIFFSEXPLORERSMAPPEDTHEWINDINGRIVERFORHUNDREDSOFMILESBEFOREREACHINGT
HEGREATWATERFALLINTHESOUTHTHECARPENTERMEASUREDEACHPLANKTWICEBEFORECUTTINGITT
OBUILDTHEFRAMEOFTHENEWBARNAFLOCKOFWHITEBIRDSCIRCLEDTHEHARBOURBEFORESETTLINGO
NTHEROOFSOFTHEFISHIN
```

### 3.2 Rail Fence cipher

**Summary statistics**

| Measure | Value | English reference |
|---------|-------|-------------------|
| Index of coincidence | 0.0698 | ≈ 0.0667 |
| Chi-squared vs English | 54.8 | ≈ 25 (df) |
| Shannon entropy (bits/letter) | 4.092 | ≈ 4.1 |
| Friedman key-length estimate | 0.9 | 1 for mono/transposition |

**Letter frequency analysis** (sorted by ciphertext count)

| Letter | Count | Ciphertext % | English % |
|--------|-------|--------------|-----------|
| E | 154 | 13.89 | 12.70 |
| T | 115 | 10.37 | 9.06 |
| R | 94 | 8.48 | 5.99 |
| S | 79 | 7.12 | 6.33 |
| H | 75 | 6.76 | 6.09 |
| A | 73 | 6.58 | 8.17 |
| N | 72 | 6.49 | 6.75 |
| I | 69 | 6.22 | 6.97 |
| O | 69 | 6.22 | 7.51 |
| L | 48 | 4.33 | 4.03 |
| D | 40 | 3.61 | 4.25 |
| F | 40 | 3.61 | 2.23 |
| C | 34 | 3.07 | 2.78 |
| U | 26 | 2.34 | 2.76 |
| G | 23 | 2.07 | 2.02 |
| M | 19 | 1.71 | 2.41 |
| P | 18 | 1.62 | 1.93 |
| B | 14 | 1.26 | 1.49 |
| W | 14 | 1.26 | 2.36 |
| V | 13 | 1.17 | 0.98 |
| Y | 10 | 0.90 | 1.97 |
| K | 5 | 0.45 | 0.77 |
| X | 3 | 0.27 | 0.15 |
| J | 1 | 0.09 | 0.15 |
| Q | 1 | 0.09 | 0.10 |
| Z | 0 | 0.00 | 0.07 |

**Most frequent trigrams:** TEE (6), RSE (5), TEA (5), SET (4), SES (4), RTE (4), ETE (4), RSR (4)

**Kasiski examination:** 137 repeated trigrams found; most common distance factors: 2 (×88), 3 (×59), 4 (×44), 7 (×31), 6 (×28), 5 (×27).

**Cipher identification (statistical, NCID-style)**

| Rank | Hypothesis | Confidence | Evidence |
|------|-----------|------------|----------|
| 1 | railfence | 0.95 | reading the zigzag with 4 rails yields English (trigram score -3.77) |
| 2 | transposition family (e.g. Rail Fence) | 0.75 | IC 0.0698 is English-like AND the letter histogram matches English (chi-squared 55) — letters were moved, not replaced |

**Automated attack**

- Attack chosen from the identifier's verdict: `railfence`
- Recovered key: `4 rails`
- Recovery accuracy vs original plaintext: **100.0%**
- Recovered plaintext (first 400 letters):
```text
TRAVELLERSWHOCROSSTHEHIGHMOUNTAINPASSOFTENSTOPATTHESMALLINNTORESTANDSHARETHE
IRSTORIESLOCALFISHERMENSAYTHEBESTCATCHCOMESJUSTAFTERTHETIDETURNSBENEATHTHETA
LLWHITECLIFFSEXPLORERSMAPPEDTHEWINDINGRIVERFORHUNDREDSOFMILESBEFOREREACHINGT
HEGREATWATERFALLINTHESOUTHTHECARPENTERMEASUREDEACHPLANKTWICEBEFORECUTTINGITT
OBUILDTHEFRAMEOFTHENEWBARNAFLOCKOFWHITEBIRDSCIRCLEDTHEHARBOURBEFORESETTLINGO
NTHEROOFSOFTHEFISHIN
```

### 3.3 Monoalphabetic substitution

**Summary statistics**

| Measure | Value | English reference |
|---------|-------|-------------------|
| Index of coincidence | 0.0698 | ≈ 0.0667 |
| Chi-squared vs English | 13545.8 | ≈ 25 (df) |
| Shannon entropy (bits/letter) | 4.092 | ≈ 4.1 |
| Friedman key-length estimate | 0.9 | 1 for mono/transposition |

**Letter frequency analysis** (sorted by ciphertext count)

| Letter | Count | Ciphertext % | English % |
|--------|-------|--------------|-----------|
| G | 154 | 13.89 | 2.02 |
| N | 115 | 10.37 | 6.75 |
| Z | 94 | 8.48 | 0.07 |
| M | 79 | 7.12 | 2.41 |
| O | 75 | 6.76 | 7.51 |
| D | 73 | 6.58 | 4.25 |
| L | 72 | 6.49 | 4.03 |
| A | 69 | 6.22 | 8.17 |
| T | 69 | 6.22 | 9.06 |
| J | 48 | 4.33 | 0.15 |
| F | 40 | 3.61 | 2.23 |
| H | 40 | 3.61 | 6.09 |
| R | 34 | 3.07 | 5.99 |
| Y | 26 | 2.34 | 1.97 |
| W | 23 | 2.07 | 2.36 |
| Q | 19 | 1.71 | 0.10 |
| V | 18 | 1.62 | 0.98 |
| I | 14 | 1.26 | 6.97 |
| K | 14 | 1.26 | 0.77 |
| X | 13 | 1.17 | 0.15 |
| U | 10 | 0.90 | 2.76 |
| B | 5 | 0.45 | 1.49 |
| E | 3 | 0.27 | 12.70 |
| C | 1 | 0.09 | 2.78 |
| P | 1 | 0.09 | 1.93 |
| S | 0 | 0.00 | 6.33 |

**Most frequent trigrams:** NOG (41), TLW (10), HAZ (9), LNO (8), MNO (7), AHN (7), OGZ (7), OGM (6)

**Kasiski examination:** 192 repeated trigrams found; most common distance factors: 2 (×183), 3 (×126), 5 (×90), 4 (×75), 6 (×66), 7 (×54).

**Cipher identification (statistical, NCID-style)**

| Rank | Hypothesis | Confidence | Evidence |
|------|-----------|------------|----------|
| 1 | monoalphabetic substitution family (incl. ROT13/Atbash) | 0.8 | IC 0.0698 is English-like but the histogram does NOT match English (chi-squared 13546) — letters were replaced 1-to-1 |

**Automated attack**

- Attack chosen from the identifier's verdict: `monoalphabetic`
- Recovered key: `DKRFGHWOTPUJQLAVCZMNYXIEBS`
- Recovery accuracy vs original plaintext: **98.5%**
- Recovered plaintext (first 400 letters):
```text
TRAVELLERSWHOCROSSTHEHIGHMOUNTAINPASSOFTENSTOPATTHESMALLINNTORESTANDSHARETHE
IRSTORIESLOCALFISHERMENSAKTHEBESTCATCHCOMESQUSTAFTERTHETIDETURNSBENEATHTHETA
LLWHITECLIFFSEXPLORERSMAPPEDTHEWINDINGRIVERFORHUNDREDSOFMILESBEFOREREACHINGT
HEGREATWATERFALLINTHESOUTHTHECARPENTERMEASUREDEACHPLANYTWICEBEFORECUTTINGITT
OBUILDTHEFRAMEOFTHENEWBARNAFLOCYOFWHITEBIRDSCIRCLEDTHEHARBOURBEFORESETTLINGO
NTHEROOFSOFTHEFISHIN
```

## Step 4 — Discussion of Findings

### 4.1 Vigenère cipher
The Vigenère cipher ciphertext has an index of coincidence of **0.0454** (English ≈ 0.0667, uniform random ≈ 0.0385) and a chi-squared statistic of **6155.4** against the standard English letter distribution, with a Shannon entropy of **4.566 bits/letter** (English prose ≈ 4.1, random letters ≈ 4.7).

The Vigenère cipher enciphers successive letters with different shift alphabets, which *flattens* the frequency distribution and pushes the IC down toward the random value. Kasiski examination of repeated trigrams and the average column IC both point to the key period, after which each column is just a Caesar shift that chi-squared analysis solves independently.

The statistical identifier's top hypothesis was **polyalphabetic substitution (e.g. Vigenère)** (correct — the actual cipher was Vigenère cipher). The automated attack recovered the key `RAVEN` and reconstructed **100.0%** of the original plaintext letters (a complete break — the plaintext was recovered exactly).

### 4.2 Rail Fence cipher
The Rail Fence cipher ciphertext has an index of coincidence of **0.0698** (English ≈ 0.0667, uniform random ≈ 0.0385) and a chi-squared statistic of **54.8** against the standard English letter distribution, with a Shannon entropy of **4.092 bits/letter** (English prose ≈ 4.1, random letters ≈ 4.7).

Because a transposition cipher only rearranges letters, the letter histogram is *identical* to that of the plaintext: the chi-squared value stays low and the IC stays at the English level. This combination — English-like statistics but unreadable text — is the classic fingerprint of a transposition cipher, and the identifier exploited exactly that.

The statistical identifier's top hypothesis was **railfence** (correct — the actual cipher was Rail Fence cipher). The automated attack recovered the key `4 rails` and reconstructed **100.0%** of the original plaintext letters (a complete break — the plaintext was recovered exactly).

### 4.3 Monoalphabetic substitution
The Monoalphabetic substitution ciphertext has an index of coincidence of **0.0698** (English ≈ 0.0667, uniform random ≈ 0.0385) and a chi-squared statistic of **13545.8** against the standard English letter distribution, with a Shannon entropy of **4.092 bits/letter** (English prose ≈ 4.1, random letters ≈ 4.7).

A monoalphabetic substitution replaces each letter 1-to-1, so the *shape* of the frequency histogram is preserved (IC stays English-like) but the histogram no longer matches English letter-for-letter, which makes the chi-squared statistic very large. Frequency analysis therefore identifies the family immediately, and the fixed or searchable key space finishes the job.

The statistical identifier's top hypothesis was **monoalphabetic substitution family (incl. ROT13/Atbash)** (correct — the actual cipher was Monoalphabetic substitution). The automated attack recovered the key `DKRFGHWOTPUJQLAVCZMNYXIEBS` and reconstructed **98.5%** of the original plaintext letters (an essentially complete break — only a few of the rarest letters remain mis-assigned, which a human analyst fixes at a glance from context).

### Overall conclusions
The experiment demonstrates the three classic statistical fingerprints of classical ciphers. **Substitution preserves position but changes identity**: monoalphabetic ciphers (including ROT13 and Atbash) keep the English-like index of coincidence while producing a letter histogram that no longer matches English, so frequency analysis defeats them directly. **Transposition preserves identity but changes position**: Rail Fence leaves the letter histogram untouched (low chi-squared, English IC), which itself betrays the cipher family and reduces the attack to a tiny key search. **Polyalphabetic substitution flattens the statistics**: Vigenère suppresses single-letter frequencies, but Kasiski examination and per-column index-of-coincidence analysis expose the key period, after which each column falls to simple chi-squared shift analysis. None of these classical systems withstands even elementary computer-assisted cryptanalysis, which is precisely why modern cryptography abandoned linguistic structure in favour of computationally hard mathematical problems.

---
*Report generated automatically by the Python cryptanalysis engine (Flask web UI + engine package). Tools referenced: CrypTool portal (cryptool.org), NCID-style statistical identification, frequency analysis, Kasiski/Friedman tests, hill-climbing substitution solver.*