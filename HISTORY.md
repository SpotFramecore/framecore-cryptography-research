# FCR research history

SPOTFRAMECORE has developed Framecore Cryptography Research since its first version. The earliest individually numbered experiment in the supplied collection is Generation 5. The collection has no separately named snapshot for generations 1–4 or 7. The entries below follow generation and revision labels. The archive does not establish calendar dates for each experiment.

## From cell experiments to native implementations

| Generation | What the surviving material records | Source in the historical collection |
|---|---|---|
| 5, 6 and 8 | Python experiments arranged 64 cells on a 4 × 4 × 4 grid. The scripts track how a change propagates through successive steps. Generation 6 separates mixing and migration, and Generation 8 also varies field values and coefficients. | fcr005_experiment.py, fcr006_experiment.py, fcr008_experiment.py |
| 9–12 | Generation 9 imports the Generation 8 step and compares four modes. Generation 10 records a useful negative result: its ring-only variant recovered the input in all 64 round trips while preserving the tested parity in all 64 cases. Generations 11 and 12 examine substitution tables, including differential and linear metrics. | fcr009_experiment.py, fcr010_research.zip, fcr011_research.zip, fcr012_research.zip |
| 13–16 | Four-bit field operations appear in Generation 13. Generation 14 compares history, remainder and quotient/remainder modes. Generation 15 tries difference, nonlinear and hybrid updates. Generation 16 retains the Generation 15 SHAKE schedule for paired forward and inverse diffusion measurements. | fcr013_experiment.py through fcr015_experiment.py, fcr016_research.zip |
| 17–18 | Experiments distinguish the effect of cell order from the effect of the update function. Generation 17 records that pure cube rotations preserve four position classes. Generation 18 explicitly flags a comparison in which both the seed handling and the update changed together. | fcr017_research.zip, fcr018_research.zip |
| 19–20 | Generation 19 investigates width changes and separates internal collisions from properties observable at the external interface. Its Fixed64 audit includes native C and two ways of computing remainders. Generation 20 builds its C implementation alongside that Generation 19 control. | fcr019_research.zip, fcr019_security_audit.zip, fcr020_research.zip |

## Wide-block designs, portability and record formats

| Generation | Main change | Source in the historical collection |
|---|---|---|
| 21 | Revision 2 describes four 128-bit field words and a power substitution. Revision 3 uses field inversion and retains MDS and ARX mixing. Revision 4 optimizes the Revision 3 implementation while preserving its format. | fcr021_research.zip and fcr021_rev2_research.zip through fcr021_rev4_research.zip |
| 22–23 | Generation 22 contains two incompatible branches: a GF(2^128) inverse design and a byte-oriented design. Generation 23 explores a byte/hybrid ARX design. Its Revision 2 combines compatible implementation changes with a reduced-round study. | fcr022_research.zip, fcr022_byte_research.zip, fcr023_research.zip, fcr023_rev2_research.zip |
| 24 | Experiments compare hardware-assisted profiles for a 512-bit block. A joint archive records the transition from Generation 24 Revision 2 to a duplex design in Generation 25. | fcr024_research.zip, fcr024_rev2_fcr025_research.zip |
| 25 | Revision 2 introduces a four-register state and a 128-byte rate. Revision 3 explores nonlinear output. The portable specification candidate freezes a byte-level definition and distinguishes R3, N256 and SIV256. This is an earlier precedent for separating a format from a particular processor backend. | fcr025_rev2_research.zip, fcr025_rev3_research.zip, fcr025_spec_candidate.zip, fcr025_release_candidate_1.zip |
| 26 | The wide-trail and Revision 2 laboratories test kernels and compositions. Revision 3 selects the 12-round S5/444 construction and documents POLY256 and NH256 profiles. Bulk1 includes an optional large-record AVX-512 path and a separate scalar backend for the Generation 26 format. | fcr026_widetrail_lab.zip, fcr026_rev2_lab.zip, fcr026_rev3_444_research.zip, FCR-026-Rev3-Bulk1.zip |
| 27 | The FlightDeck and chaSIV-NKS composition study uses a frozen Generation 26 control. The archive explicitly describes Generation 27 as a study without an approved specification. | fcr027_composition_study.zip |
| 28 | Revision 1 introduces a record profile with master-key commitment. Revision 2 binds associated data in the outer commitment. Its research overlay and complete implementation packages are preserved separately. | FCR-028-Rev1.zip, FCR-028-Rev2-Research.zip, FCR-028-Rev2-Opt2-Full.zip |
| 29 | The record design evolves across revisions. Revision 2 separates record authentication from the body permutation. Revision 4 uses POLYVAL. Revision 5 transmits both an authentication tag and a context commitment in its committing format. Optimization 1 adds a reader that publishes verified plaintext in reusable storage. | FCR-029-Rev2-Full.zip, FCR-029-Rev3-Full.zip, FCR-029-Rev4-Opt1-Full.zip, FCR-029-Rev5-Opt1-Full.zip |

## Reading the evidence

A diffusion count on a Python cell prototype, the cost of a native permutation and the time to open a verified record measure different operations. Numerical comparisons require matching the workload, implementation, machine and output contract. Security reasoning also belongs to the construction and assumptions examined in the corresponding snapshot.

The first public research package focuses on **Generation 29, Revision 5, Optimization 1**. See the [paper](paper/FCR029-paper.pdf), [matched-output experiment](benchmarks/matched-open/README.md) and [security assumptions](rev5/SECURITY.md). Historical package names above identify the author's preserved archives. The original observations have not been rerun for this history.
