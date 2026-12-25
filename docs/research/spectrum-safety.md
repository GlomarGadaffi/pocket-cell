# Spectrum and safety: operating this test cell in the United States

**This is not legal advice.** It is an engineer's reading of published rules, written to show what
must be settled before anything transmits. Before you rely on it, ask a communications lawyer or the
FCC's Office of Engineering and Technology (OET).

Nothing here was measured, transmitted or tested. This repository contains no radio code.

Rules were read from the eCFR text dated 2026-12-18
(`https://www.ecfr.gov/current/title-47/section-<number>`). Upstream file references are to
`third_party/NoModem` at commit `9d2c0de`. Labels used below:

- **Sourced**: the cited text says it.
- **Inference**: our reading of how cited text applies to this project.
- **Assumed** or **not verified**: no source checked.

## Summary

| Question | Answer | Basis |
|---|---|---|
| May the cell transmit over the air on band 1 without a licence? | No. | 47 USC 301 |
| Is there an unlicensed or lightly licensed option that a band 1 phone can use? | None found. | Section 3 |
| Does a fully shielded setup need an experimental licence? | No, if operation is fully contained in an anechoic chamber or Faraday cage. | 47 CFR 5.54(g) |
| Can a phone on this cell call 911? | No. | Upstream README; section 5 |
| Can the cell affect other people's phones if it leaks? | Yes. | Section 6 |
| Is a lab confirmed for this project? | No. Nothing may transmit until the owner confirms one. | Project rule |

## 1. The baseline rule

- **Sourced:** "No person shall use or operate any apparatus for the transmission of energy or
  communications or signals by radio" except under the Communications Act and a licence granted under
  it ([47 USC 301](https://www.law.cornell.edu/uscode/text/47/301)).
- **Sourced:** wilful or malicious interference with licensed or government radio communications is
  separately prohibited ([47 USC 333](https://www.law.cornell.edu/uscode/text/47/333)).
- **Sourced:** FCC base forfeiture amounts are $10,000 for operation without an instrument of
  authorization and $7,000 for interference
  ([47 CFR 1.80](https://www.ecfr.gov/current/title-47/section-1.80), penalty table). These are
  starting points, not limits.
- **Sourced:** a phone's authority to transmit on a carrier network comes from the licence of the
  carrier serving it ([47 CFR 1.903(c)](https://www.ecfr.gov/current/title-47/section-1.903)).
  **Inference:** that does not cover a phone talking to your own cell, so the phone's uplink needs
  the same cover as the cell's downlink.

## 2. What band 1 is in the US

3GPP band 1 is 1920-1980 MHz phone-to-cell and 2110-2170 MHz cell-to-phone (upstream `README.md:87`).
The upstream cell is built for 2140 MHz down and 1950 MHz up (`apps/cell_tower/main/app_main.c:38-39`),
10 MHz wide (`README.md:367`). In the US those frequencies belong to others:

| US allocation | Use | Source |
|---|---|---|
| 1920-1930 MHz | Unlicensed PCS (DECT 6.0 phones use it) | [47 CFR 15.301](https://www.ecfr.gov/current/title-47/section-15.301); the DECT naming is not verified here |
| 1930-1945, 1945-1950, 1950-1965 MHz | Licensed PCS blocks A, D, B: the **base station** side of each pair | [47 CFR 24.229](https://www.ecfr.gov/current/title-47/section-24.229) |
| 2135-2140, 2140-2145 MHz | Licensed AWS blocks D and E: the base station side | [47 CFR 27.5(h)](https://www.ecfr.gov/current/title-47/section-27.5) |

**Inference, and the main hazard:** with the upstream defaults, a phone on this cell would transmit
at 1945-1955 MHz. US PCS phones **receive** there. The cell would transmit at 2135-2145 MHz, where
AWS phones receive. Both directions fall on commercial downlink spectrum. Moving within band 1 does
not help: every band 1 uplink frequency in the US falls in unlicensed PCS (1920-1930 MHz) or in PCS base-to-phone
spectrum (1930-1980 MHz).

## 3. Unlicensed or lightly licensed options, 1840-2780 MHz

The upstream radio is described as reaching about 1840 to 2780 MHz (`README.md:67`). This section
covers the options we checked. We did not read the whole allocation table
([47 CFR 2.106](https://www.ecfr.gov/current/title-47/section-2.106)).

| Option | Why it does not work here |
|---|---|
| Unlicensed PCS, 1920-1930 MHz (Part 15 subpart D) | Emission bandwidth must be under 2.5 MHz and the device must monitor the channel before transmitting ([15.323(a), (c)](https://www.ecfr.gov/current/title-47/section-15.323)). Peak power is capped ([15.319(c)](https://www.ecfr.gov/current/title-47/section-15.319)). The upstream cell is 10 MHz wide. **Inference:** it does not listen before transmitting, and its FDD downlink would still be at 2110 MHz or above. |
| 2400-2483.5 MHz (Part 15) | Digital modulation is allowed under technical limits ([15.247](https://www.ecfr.gov/current/title-47/section-15.247)). Up to five home-built devices for personal use need no equipment authorization but must still meet the limits and cause no harmful interference ([15.23](https://www.ecfr.gov/current/title-47/section-15.23), [15.5](https://www.ecfr.gov/current/title-47/section-15.5)). A band 1 phone cannot tune here. **Not verified:** we know of no LTE FDD band in this range. |
| Amateur, 2300-2310 and 2390-2450 MHz | Needs an amateur licence. Messages encoded to obscure their meaning are prohibited ([97.113(a)(4)](https://www.ecfr.gov/current/title-47/section-97.113)), and LTE normally ciphers its traffic. No pecuniary use (97.113(a)(3)). Not band 1. |
| WCS 2305-2360, BRS/EBS from 2496 MHz | Licensed ([27.5(a), (i)](https://www.ecfr.gov/current/title-47/section-27.5)). Not band 1. |
| CBRS | Sits at 3.5 GHz, outside the radio's range. **Assumed** from common knowledge of Part 96; not read for this note. |

Parts of this range are also Part 15 restricted bands (2200-2300, 2310-2390, 2483.5-2500 and
2690-2900 MHz), where intentional emissions are not allowed under Part 15
([15.205(a)](https://www.ecfr.gov/current/title-47/section-15.205)).

**Conclusion (inference):** for a band 1 phone there is no unlicensed route over the air. The routes
are full containment or an experimental authorization.

**Not verified:** whether the ESP32-S3 module's FCC certification says anything about this use.
**Inference:** a grant covering Wi-Fi and Bluetooth does not cover emitting an LTE waveform.

## 4. Lawful routes

### 4.1 Full containment

- **Sourced:** "An experimental license is not required when operation of a radiofrequency device is
  fully contained within an anechoic chamber or a Faraday cage"
  ([47 CFR 5.54(g)](https://www.ecfr.gov/current/title-47/section-5.54)).
- **Inference:** "fully contained" covers the cell, the phone, both antennas and every cable. The
  rule gives no shielding figure in dB, and we have none to offer. The person running the lab has to
  show containment, for example by measuring leakage.
- **Assumed:** cables entering the enclosure (USB, Ethernet, power) can carry RF out and need
  filtered or fibre feed-throughs. An open door during operation ends containment.
- **Assumed:** attenuators on a cable alone are not containment. The board's traces and antenna
  radiate, and a consumer phone normally has no antenna connector, so the phone has to be inside the
  enclosure. The upstream project asks for a cabled board inside a shielded lab, or a licence
  (`README.md:356-359`).

### 4.2 Experimental authorization (Part 5)

- **Sourced:** permitted purposes include technical research and technical demonstrations
  ([5.3](https://www.ecfr.gov/current/title-47/section-5.3)).
- **Sourced:** a conventional licence is for a specific project, normally two years. A special
  temporary authorization (STA) covers up to six months
  ([5.54](https://www.ecfr.gov/current/title-47/section-5.54),
  [5.71](https://www.ecfr.gov/current/title-47/section-5.71)).
- **Sourced:** applications go through [fcc.gov/els](http://www.fcc.gov/els). An STA is filed at
  least 10 days before operation and states location, equipment, frequencies, power and emission
  ([5.61](https://www.ecfr.gov/current/title-47/section-5.61)). A conventional licence also needs a
  narrative of the research
  ([5.63](https://www.ecfr.gov/current/title-47/section-5.63)).
- **Sourced:** any allocated frequency may be requested with justification, on a shared basis
  ([5.85](https://www.ecfr.gov/current/title-47/section-5.85)). Operation must not cause harmful
  interference; if it does, transmission stops at once
  ([5.84](https://www.ecfr.gov/current/title-47/section-5.84)). The grant may be cancelled at any time
  ([5.83](https://www.ecfr.gov/current/title-47/section-5.83)).
- **Sourced:** station identification rules apply unless the authorization exempts the station
  ([5.115](https://www.ecfr.gov/current/title-47/section-5.115)). LTE has no place to send a call sign
  as written, so ask for the exemption (**inference**).
- **Not verified:** processing time, fees, and whether OET will grant PCS or AWS frequencies to an
  individual without the affected licensee's consent. Expect to need that consent (**assumed**).

A program experimental licence is limited to institutions and manufacturers
([5.54(c)](https://www.ecfr.gov/current/title-47/section-5.54)).

A written authorization from a spectrum licensee is the other route the upstream project names
(`README.md:256-260`). We did not check the leasing rules.

## 5. Emergency calls

**A phone on this cell cannot make emergency calls.** Upstream: "Nobody can make a call on this cell,
not even an emergency call" (`README.md:358-359`). The gateway planned here does not change that.

- **Sourced:** the FCC duty to pass all 911 calls, including from non-subscribers, applies to
  commercial mobile (CMRS) providers
  ([47 CFR 9.10(a), (b)](https://www.ecfr.gov/current/title-47/section-9.10)). CMRS means a service
  provided for profit, interconnected and available to the public
  ([9.3](https://www.ecfr.gov/current/title-47/section-9.3)).
  **Inference:** a private contained test cell is not one. Having no legal 911 duty does not remove
  the risk in section 6.
- **The PBX has its own duties.** A person installing or operating a multi-line telephone system in
  the US must configure it so that a user can dial 911 directly, with notification and dispatchable
  location requirements
  ([47 CFR 9.16](https://www.ecfr.gov/current/title-47/section-9.16)).
  **Inference:** this can apply to a pocket-dial installation regardless of this cell. A cell phone
  attached here must not be counted as a 911-capable station.

## 6. Risk to nearby phones

- **Sourced (3GPP):** a phone without normal service may camp on an "acceptable cell" to make
  emergency calls and to receive earthquake, tsunami and public warning messages (ETWS, CMAS). The
  minimum is that the cell is not barred and passes cell selection
  ([ETSI TS 136 304 V18.4.0](https://www.etsi.org/deliver/etsi_ts/136300_136399/136304/18.04.00_60/ts_136304v180400p.pdf),
  clause 4.3). The network code does not have to match.
- **Sourced (upstream code):** the cell broadcasts itself as not barred and not reserved, with the
  lowest selection threshold, -140 dBm (`components/tower/enb/enb_sib1.c:81-89`).
- **Inference:** a stranger's phone with no coverage from its own network could camp on a leaking
  cell. It would then be unable to rely on it for 911 or receive alerts there. **Not verified:** what
  a particular handset does when it wants to dial 911 while camped on a cell that offers no emergency
  service. Assume the call can fail.
- **Sourced (upstream code):** the cell serves only test (MCC 001) and private (MCC 999) codes
  (`components/tower/core/tower_core.h:40-43`), and answers an identity it does not know with a reject
  (`components/tower/core/tower_attach.c:323`). This limits who gets service. It does not stop a phone
  from camping, and it does not stop radio interference.
- **Inference:** an attach attempt by a stranger's phone can hand the cell that phone's subscriber
  identity. Federal law restricts installing devices that capture identifying signalling information
  without a court order ([18 USC 3121](https://www.law.cornell.edu/uscode/text/18/3121),
  [3127](https://www.law.cornell.edu/uscode/text/18/3127)), subject to exceptions we did not analyse.
  Do not log or keep identities of phones you do not own.
- **Inference:** interference on the frequencies in section 2 can degrade service, including 911, for
  nearby subscribers who never connect to the cell.

Keep the test network code, use only your own devices, and do not change the upstream restriction.

## 7. US phones that support band 1

Band support depends on the exact model number. Check the label or settings screen of the phone in
hand.

| Phone (US model) | Band 1 LTE | Source |
|---|---|---|
| iPhone 16 (A3081), 17 (A3258), 17e (A3575), Air (A3260), 18 Pro (A3472), 18 Pro Max (A3473), Duo (A3447) | Listed | [Apple](https://www.apple.com/iphone/cellular/) |
| Pixel 9a (GXQ96), 10 (GLBW0), 10 Pro (G4QUR), 10 Pro XL (GUL82), 10a (GE1GQ), 11 (GPQQ7), 11 Pro (G7SWN), 11 Pro XL (GBC0H) | Listed | [Google](https://support.google.com/pixelphone/answer/7158570?hl=en) |
| Older iPhone and Pixel models, Samsung and others | Not verified | |

The tables were read through an automated page summary and only in part. Recheck the row you rely on.

Band support is necessary, not sufficient. Upstream reports **one Android phone** with a test SIM
signing in (`README.md:364`). We do not know whether any phone listed above will attach. SIM locks,
carrier settings and test-network selection behaviour are **not verified**. A phone used for this
should be a spare with its normal SIM removed, never anyone's only means of calling 911
(**recommendation**).

## 8. Gate before any transmit step

All of these, confirmed by the owner in writing, before any firmware that transmits is built or run:

1. The setup is fully contained (section 4.1), **or** an experimental authorization or licensee
   permission covers the exact frequencies, power and location, for both cell and phone.
2. The frequencies are ones the owner is permitted to use. The upstream defaults are not, over the air.
3. Only the owner's test phone and test SIM, with MCC 001 or 999.
4. Another working phone is available for emergencies, outside the enclosure.
5. A way to cut power to the cell at once.

As of 2026-12-24 none of these is confirmed.
