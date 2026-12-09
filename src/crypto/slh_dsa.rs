//! SLH-DSA-SHA2-128s (FIPS 205), adapted from slh-dsa.h and go-minisign's internal/slhdsa.

use std::convert::TryInto;
use std::hint::black_box;

use sha2::block_api::compress256;
use sha2::{Digest, Sha256};

use super::util::{fixed_time_eq, zeroize};

const N: usize = 16;
const LAYERS: usize = 7;
const XMSS_HEIGHT: u32 = 9;
const FORS_TREES: usize = 14;
const FORS_HEIGHT: u32 = 12;
const WOTS_CHAINS: usize = 35;
const WOTS_MAX: u32 = 15;
const CONTEXT_MAX_BYTES: usize = 255;

const FORS_SIG_BYTES: usize = (1 + FORS_HEIGHT as usize) * N;
const XMSS_SIG_BYTES: usize = (WOTS_CHAINS + XMSS_HEIGHT as usize) * N;
const HT_SIG_OFFSET: usize = N + FORS_TREES * FORS_SIG_BYTES;
const XMSS_LEAF_MASK: u64 = (1 << XMSS_HEIGHT) - 1;
const TREE_MASK: u64 = (1 << ((LAYERS - 1) * XMSS_HEIGHT as usize)) - 1;

pub(crate) const SEED_BYTES: usize = 3 * N;
pub(crate) const RANDOMNESS_BYTES: usize = N;
const PUBLICKEY_BYTES: usize = 2 * N;
const SECRETKEY_BYTES: usize = 4 * N;
pub(crate) const SIGNATURE_BYTES: usize = HT_SIG_OFFSET + LAYERS * XMSS_SIG_BYTES;

const ADRS_WOTS_HASH: u8 = 0;
const ADRS_WOTS_PK: u8 = 1;
const ADRS_TREE: u8 = 2;
const ADRS_FORS_TREE: u8 = 3;
const ADRS_FORS_ROOTS: u8 = 4;
const ADRS_WOTS_PRF: u8 = 5;
const ADRS_FORS_PRF: u8 = 6;

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// ADRS without its last two fields, which thash() takes separately.
#[derive(Clone, Copy)]
struct Address([u8; 14]);

impl Address {
    fn new(layer: usize, tree: u64) -> Self {
        let mut adrs = [0u8; 14];
        adrs[0] = layer as u8;
        adrs[1..9].copy_from_slice(&tree.to_be_bytes());
        Address(adrs)
    }

    fn with_type(&self, kind: u8, key_pair: u32) -> Self {
        let mut adrs = self.0;
        adrs[9] = kind;
        adrs[10..14].copy_from_slice(&key_pair.to_be_bytes());
        Address(adrs)
    }
}

struct Hasher {
    seeded: [u32; 8],
    blocks: [[u8; 64]; 10],
}

impl Hasher {
    // Every thash() call starts with the same PK.seed block, so it's compressed only once.
    fn new(pk_seed: &[u8]) -> Self {
        let mut blocks = [[0u8; 64]; 10];
        blocks[0][..N].copy_from_slice(pk_seed);
        let mut seeded = SHA256_IV;
        compress256(&mut seeded, &blocks[..1]);
        Hasher { seeded, blocks }
    }

    fn thash(&mut self, adrs: &Address, word1: u32, word2: u32, input: &[&[u8]]) -> [u8; N] {
        let buf = self.blocks.as_flattened_mut();
        buf[..14].copy_from_slice(&adrs.0);
        buf[14..18].copy_from_slice(&word1.to_be_bytes());
        buf[18..22].copy_from_slice(&word2.to_be_bytes());
        let mut len = 22;
        for part in input {
            buf[len..len + part.len()].copy_from_slice(part);
            len += part.len();
        }
        let end = (len + 9).div_ceil(64) * 64;
        buf[len] = 0x80;
        buf[len + 1..end - 8].fill(0);
        buf[end - 8..end].copy_from_slice(&((64 + len as u64) * 8).to_be_bytes());
        let mut state = self.seeded;
        compress256(&mut state, &self.blocks[..end / 64]);
        let mut out = [0u8; N];
        for i in 0..N / 4 {
            out[4 * i..4 * i + 4].copy_from_slice(&state[i].to_be_bytes());
        }
        out
    }
}

struct State<'a> {
    hasher: Hasher,
    sk_seed: &'a [u8],
    chains: [[u8; N]; WOTS_CHAINS],
    stack: [[u8; N]; FORS_HEIGHT as usize + 1],
    roots: [[u8; N]; FORS_TREES],
}

impl Drop for State<'_> {
    fn drop(&mut self) {
        zeroize(self.hasher.blocks.as_flattened_mut());
        zeroize(self.chains.as_flattened_mut());
        zeroize(self.stack.as_flattened_mut());
        zeroize(self.roots.as_flattened_mut());
    }
}

impl<'a> State<'a> {
    fn new(pk_seed: &[u8], sk_seed: &'a [u8]) -> Self {
        State {
            hasher: Hasher::new(pk_seed),
            sk_seed,
            chains: [[0; N]; WOTS_CHAINS],
            stack: [[0; N]; FORS_HEIGHT as usize + 1],
            roots: [[0; N]; FORS_TREES],
        }
    }

    // `self.chains` must already hold each chain's value at its `start` step.
    fn wots_public_key(
        &mut self,
        base: &Address,
        key_pair: u32,
        start: &[u32; WOTS_CHAINS],
    ) -> [u8; N] {
        let adrs = base.with_type(ADRS_WOTS_HASH, key_pair);
        // Stepping all chains together lets the CPU overlap independent hashes.
        for step in 0..WOTS_MAX {
            for (i, node) in self.chains.iter_mut().enumerate() {
                if step >= start[i] {
                    *node = self.hasher.thash(&adrs, i as u32, step, &[&node[..]]);
                }
            }
        }
        let adrs = base.with_type(ADRS_WOTS_PK, key_pair);
        self.hasher
            .thash(&adrs, 0, 0, &[self.chains.as_flattened()])
    }

    // FORS leaf indices include the tree number, so two FORS trees never share an address.
    fn tree_root(
        &mut self,
        mut auth: Option<(&mut SigWriter, usize)>,
        base: &Address,
        key_pair: u32,
        signed_leaf: u32,
        fors: bool,
    ) -> [u8; N] {
        let (height, adrs) = if fors {
            (FORS_HEIGHT, base.with_type(ADRS_FORS_TREE, key_pair))
        } else {
            (XMSS_HEIGHT, base.with_type(ADRS_TREE, 0))
        };
        let first_leaf = (signed_leaf >> height) << height;
        let mut top = 0;
        for i in 0..1u32 << height {
            let mut index = first_leaf + i;
            let mut node = if fors {
                let prf_adrs = base.with_type(ADRS_FORS_PRF, key_pair);
                let secret = self.hasher.thash(&prf_adrs, 0, index, &[self.sk_seed]);
                self.hasher.thash(&adrs, 0, index, &[&secret])
            } else {
                let prf_adrs = base.with_type(ADRS_WOTS_PRF, index);
                for (j, chain) in self.chains.iter_mut().enumerate() {
                    *chain = self.hasher.thash(&prf_adrs, j as u32, 0, &[self.sk_seed]);
                }
                self.wots_public_key(base, index, &[0; WOTS_CHAINS])
            };
            // Merge with the stack while this node is a right child.
            for z in 0.. {
                if let Some((writer, offset)) = auth.as_mut() {
                    if z < height && index == (signed_leaf >> z) ^ 1 {
                        writer.write(*offset + z as usize * N, &node);
                    }
                }
                if (i >> z) & 1 == 0 {
                    break;
                }
                index >>= 1;
                top -= 1;
                node = self
                    .hasher
                    .thash(&adrs, z + 1, index, &[&self.stack[top], &node]);
            }
            self.stack[top] = node;
            top += 1;
        }
        self.stack[0]
    }
}

fn chain(
    hasher: &mut Hasher,
    node: &mut [u8; N],
    adrs: &Address,
    chain: u32,
    start: u32,
    end: u32,
) {
    for step in start..end {
        *node = hasher.thash(adrs, chain, step, &[&node[..]]);
    }
}

fn root_from_path(
    hasher: &mut Hasher,
    mut node: [u8; N],
    adrs: &Address,
    mut index: u32,
    auth: &[u8],
) -> [u8; N] {
    for z in 0..auth.len() / N {
        let sibling = &auth[z * N..(z + 1) * N];
        let (left, right): (&[u8], &[u8]) = if index & 1 == 1 {
            (sibling, &node)
        } else {
            (&node, sibling)
        };
        index >>= 1;
        node = hasher.thash(adrs, z as u32 + 1, index, &[left, right]);
    }
    node
}

fn wots_digits(node: &[u8; N]) -> [u32; WOTS_CHAINS] {
    let mut digits = [0u32; WOTS_CHAINS];
    let mut checksum = 0u32;
    for (i, &b) in node.iter().enumerate() {
        digits[2 * i] = (b >> 4) as u32;
        digits[2 * i + 1] = (b & 0x0f) as u32;
        checksum += 2 * WOTS_MAX - digits[2 * i] - digits[2 * i + 1];
    }
    digits[2 * N] = (checksum >> 8) & 0x0f;
    digits[2 * N + 1] = (checksum >> 4) & 0x0f;
    digits[2 * N + 2] = checksum & 0x0f;
    digits
}

fn with_message(h: Sha256, ctx: &[u8], msg: &[u8]) -> Sha256 {
    h.chain_update([0, ctx.len() as u8])
        .chain_update(ctx)
        .chain_update(msg)
}

// HMAC-SHA-256(SK.prf, opt_rand || M'), truncated to N bytes.
fn prf_msg(sk_prf: &[u8], opt_rand: &[u8; N], ctx: &[u8], msg: &[u8]) -> [u8; N] {
    let mut pad = [0x36u8; 64];
    for (p, k) in pad.iter_mut().zip(sk_prf) {
        *p ^= k;
    }
    let inner = with_message(
        Sha256::new().chain_update(&pad[..]).chain_update(opt_rand),
        ctx,
        msg,
    )
    .finalize();
    for p in pad.iter_mut() {
        *p ^= 0x36 ^ 0x5c;
    }
    let mac = Sha256::new()
        .chain_update(&pad[..])
        .chain_update(inner)
        .finalize();
    zeroize(&mut pad);
    let mut r = [0u8; N];
    r.copy_from_slice(&mac[..N]);
    r
}

// H_msg ends with MGF1, but a single block covers the 30 bytes we need.
fn select_keys(r: &[u8], pk: &[u8], ctx: &[u8], msg: &[u8]) -> ([u32; FORS_TREES], u64, u32) {
    let inner = with_message(Sha256::new().chain_update(r).chain_update(pk), ctx, msg).finalize();
    let digest = Sha256::new()
        .chain_update(r)
        .chain_update(&pk[..N])
        .chain_update(inner)
        .chain_update([0u8; 4])
        .finalize();
    let mut fors_leaves = [0u32; FORS_TREES];
    for i in (0..FORS_TREES).step_by(2) {
        let b = &digest[i / 2 * 3..];
        fors_leaves[i] = (i as u32) << FORS_HEIGHT | (b[0] as u32) << 4 | (b[1] as u32) >> 4;
        fors_leaves[i + 1] =
            (i as u32 + 1) << FORS_HEIGHT | ((b[1] & 0x0f) as u32) << 8 | b[2] as u32;
    }
    let mut tree = [0u8; 8];
    tree.copy_from_slice(&digest[20..28]);
    let tree = u64::from_be_bytes(tree) & TREE_MASK;
    let key_pair = (u16::from_be_bytes([digest[28], digest[29]]) as u64 & XMSS_LEAF_MASK) as u32;
    (fors_leaves, tree, key_pair)
}

struct SigWriter<'a> {
    sig: &'a mut [u8; SIGNATURE_BYTES],
    compare_only: bool,
    diff: u8,
}

impl SigWriter<'_> {
    fn write(&mut self, offset: usize, data: &[u8]) {
        let dst = &mut self.sig[offset..offset + data.len()];
        if self.compare_only {
            self.diff |= u8::from(!fixed_time_eq(dst, data));
        } else {
            dst.copy_from_slice(data);
        }
    }
}

fn sign_pass(
    writer: &mut SigWriter,
    sk: &[u8; SECRETKEY_BYTES],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: &[u8; N],
) -> bool {
    let (sk_seed, sk_prf, pk) = (&sk[..N], &sk[N..2 * N], &sk[2 * N..]);
    let mut s = State::new(&pk[..N], sk_seed);
    let r = prf_msg(sk_prf, opt_rand, ctx, msg);
    writer.write(0, &r);
    let (fors_leaves, mut tree, mut key_pair) = select_keys(&r, pk, ctx, msg);

    let adrs = Address::new(0, tree);
    let prf_adrs = adrs.with_type(ADRS_FORS_PRF, key_pair);
    for (i, &leaf) in fors_leaves.iter().enumerate() {
        let offset = N + i * FORS_SIG_BYTES;
        writer.write(offset, &s.hasher.thash(&prf_adrs, 0, leaf, &[sk_seed]));
        s.roots[i] = s.tree_root(
            Some((&mut *writer, offset + N)),
            &adrs,
            key_pair,
            leaf,
            true,
        );
    }
    let roots_adrs = adrs.with_type(ADRS_FORS_ROOTS, key_pair);
    let mut node = s.hasher.thash(&roots_adrs, 0, 0, &[s.roots.as_flattened()]);

    for layer in 0..LAYERS {
        let offset = HT_SIG_OFFSET + layer * XMSS_SIG_BYTES;
        let adrs = Address::new(layer, tree);
        let prf_adrs = adrs.with_type(ADRS_WOTS_PRF, key_pair);
        let hash_adrs = adrs.with_type(ADRS_WOTS_HASH, key_pair);
        for (i, &digit) in wots_digits(&node).iter().enumerate() {
            let mut chain_node = s.hasher.thash(&prf_adrs, i as u32, 0, &[sk_seed]);
            chain(
                &mut s.hasher,
                &mut chain_node,
                &hash_adrs,
                i as u32,
                0,
                digit,
            );
            writer.write(offset + i * N, &chain_node);
        }
        node = s.tree_root(
            Some((&mut *writer, offset + WOTS_CHAINS * N)),
            &adrs,
            0,
            key_pair,
            false,
        );
        key_pair = (tree & XMSS_LEAF_MASK) as u32;
        tree >>= XMSS_HEIGHT;
    }
    fixed_time_eq(&node, &pk[N..])
}

// A fault while signing can leak enough to forge signatures, and verifying the result alone misses some faults (ePrint 2023/042).
fn sign_into(
    sig: &mut [u8; SIGNATURE_BYTES],
    sk: &[u8; SECRETKEY_BYTES],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: &[u8; N],
) -> bool {
    for pass in 0..2 {
        #[cfg(test)]
        if pass == 1 {
            tests::inject_fault(sig);
        }
        let mut writer = SigWriter {
            sig: &mut *sig,
            compare_only: pass != 0,
            diff: 0,
        };
        if !sign_pass(&mut writer, sk, msg, ctx, black_box(opt_rand)) || black_box(writer.diff) != 0
        {
            zeroize(sig);
            return false;
        }
    }
    let mut pk = [0u8; PUBLICKEY_BYTES];
    pk.copy_from_slice(&sk[2 * N..]);
    if !verify(&pk, msg, ctx, &sig[..]) {
        zeroize(sig);
        return false;
    }
    true
}

pub fn keypair(seed: &[u8; SEED_BYTES]) -> ([u8; SECRETKEY_BYTES], [u8; PUBLICKEY_BYTES]) {
    let mut s = State::new(&seed[2 * N..], &seed[..N]);
    let root = s.tree_root(None, &Address::new(LAYERS - 1, 0), 0, 0, false);
    let mut sk = [0u8; SECRETKEY_BYTES];
    sk[..SEED_BYTES].copy_from_slice(seed);
    sk[SEED_BYTES..].copy_from_slice(&root);
    let mut pk = [0u8; PUBLICKEY_BYTES];
    pk.copy_from_slice(&sk[2 * N..]);
    (sk, pk)
}

// Signatures are deterministic when `rnd` is `None`.
pub fn sign(
    sk: &[u8; SECRETKEY_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: Option<&[u8; RANDOMNESS_BYTES]>,
) -> Option<Box<[u8; SIGNATURE_BYTES]>> {
    if ctx.len() > CONTEXT_MAX_BYTES {
        return None;
    }
    let opt_rand = match rnd {
        Some(rnd) => rnd,
        None => sk[2 * N..3 * N].try_into().unwrap(),
    };
    let mut sig = Box::new([0u8; SIGNATURE_BYTES]);
    sign_into(&mut sig, sk, msg, ctx, opt_rand).then_some(sig)
}

pub fn verify(pk: &[u8; PUBLICKEY_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIGNATURE_BYTES || ctx.len() > CONTEXT_MAX_BYTES {
        return false;
    }
    let mut s = State::new(&pk[..N], &[]);
    let (fors_leaves, mut tree, mut key_pair) = select_keys(&sig[..N], pk, ctx, msg);

    let adrs = Address::new(0, tree);
    let tree_adrs = adrs.with_type(ADRS_FORS_TREE, key_pair);
    for (i, &leaf) in fors_leaves.iter().enumerate() {
        let tree_sig = &sig[N + i * FORS_SIG_BYTES..N + (i + 1) * FORS_SIG_BYTES];
        let leaf_node = s.hasher.thash(&tree_adrs, 0, leaf, &[&tree_sig[..N]]);
        s.roots[i] = root_from_path(&mut s.hasher, leaf_node, &tree_adrs, leaf, &tree_sig[N..]);
    }
    let roots_adrs = adrs.with_type(ADRS_FORS_ROOTS, key_pair);
    let mut node = s.hasher.thash(&roots_adrs, 0, 0, &[s.roots.as_flattened()]);

    for layer in 0..LAYERS {
        let layer_sig = &sig[HT_SIG_OFFSET + layer * XMSS_SIG_BYTES..][..XMSS_SIG_BYTES];
        let adrs = Address::new(layer, tree);
        let digits = wots_digits(&node);
        s.chains
            .as_flattened_mut()
            .copy_from_slice(&layer_sig[..WOTS_CHAINS * N]);
        node = s.wots_public_key(&adrs, key_pair, &digits);
        let tree_adrs = adrs.with_type(ADRS_TREE, 0);
        node = root_from_path(
            &mut s.hasher,
            node,
            &tree_adrs,
            key_pair,
            &layer_sig[WOTS_CHAINS * N..],
        );
        key_pair = (tree & XMSS_LEAF_MASK) as u32;
        tree >>= XMSS_HEIGHT;
    }
    fixed_time_eq(&node, &pk[N..])
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use ct_codecs::{Decoder, Hex};
    use sha2::{Digest, Sha256};

    use super::*;

    thread_local! {
        static FAULT: Cell<Option<Box<[u8; SIGNATURE_BYTES]>>> = const { Cell::new(None) };
    }

    pub(super) fn inject_fault(sig: &mut [u8; SIGNATURE_BYTES]) {
        if let Some(replacement) = FAULT.with(Cell::take) {
            *sig = *replacement;
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        Hex::decode_to_vec(s, None).unwrap()
    }

    #[test]
    fn acvp_keygen() {
        // From NIST's ACVP server: seed (SK.seed || SK.prf || PK.seed) and the expected public key.
        let vectors = [
            ("1010A04FBDBBE331EF54E52B4E58BCB00A7334AC5998AF386CD155D989D6246C50DB57E8F03F02B7C670E4611F07C8CF", "50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056"),
            ("B7B737F12B3126A62C1AB73D2CA01ADEC2167A2459932E6FF8F10367F8467F469F564C6AB55A5F663F8BC049666EFC89", "9F564C6AB55A5F663F8BC049666EFC896B21ACB2ABF1D74E993FC76E06DB1962"),
            ("B5115CE989668E700771AB7FE5B8F3E1AC448A60890EBB7A2335FB38DB696E178096548A91C3A0F686BA9ACFBC0D06A8", "8096548A91C3A0F686BA9ACFBC0D06A81F878F269B0687BE4FA53264A8556C85"),
            ("6B2D67CDB05FA1A24FF5DD4881509C48D1D9D7721D5C9FD194AA18FF1F1C657295D6A52C52D83790DF43608E80F6D4F7", "95D6A52C52D83790DF43608E80F6D4F7DAC02EA78453B5F6247F9157A32C941A"),
            ("2DBCE5D1E318E5CE6532261D1D48F628B42FBB71BD91AE7136909FEA9FB8F9BADDB5ACC575C0D719A20F7A74716492F4", "DDB5ACC575C0D719A20F7A74716492F4EB19252B42A79B6F5A097A7CAF3BBFD4"),
            ("5F670F5ED1EA84DF38F472C16A2DF47AE2E626BC95F5ABC2472FDA2051063ABF0186B4F35049F19613B975A21A53F026", "0186B4F35049F19613B975A21A53F02662F148777EDA8E24D7379ED05FDB4B88"),
            ("B39A3CD38B5DD5BCF49C5F8BB8FBE4E1271CA546A348E3080A031F38A98CCA2B89DA51CFC0296D914AFAF6EBB243A379", "89DA51CFC0296D914AFAF6EBB243A379EE3E53BD7AF18F9FADC6F7D50E4F53A9"),
            ("B70D688A79CFCD4E8708DAE5B995F0CF18AC1F21211479405E4AE74AF51918AA5082C529A72E7025135C6997A390937F", "5082C529A72E7025135C6997A390937FB512C9C07AC3D32C1128BE8D0AD92BCF"),
            ("CF53E7C99A05550D921DFEF36CBFFDDCB571C81A1E418B06C9DE24FF61B783C771D24843953E52386EAE2E0E3F2011A5", "71D24843953E52386EAE2E0E3F2011A5692D0044FD3A6A200E310E12A057DE4D"),
            ("EC0FD3237800BC3E1E2A496B9FF2560415265542E0F79C100199CEB733A47F5AC394A5D365287FFE3ACDC4A28C582F64", "C394A5D365287FFE3ACDC4A28C582F648BA6FE906FA909E8A7775BEAFB966F2D"),
        ];
        for (seed, pk) in vectors {
            let seed = hex(seed);
            let (sk, generated_pk) = keypair(seed[..].try_into().unwrap());
            assert_eq!(generated_pk[..], hex(pk)[..]);
            assert_eq!(sk[..SEED_BYTES], seed[..]);
            assert_eq!(sk[2 * N..], generated_pk[..]);
        }
    }

    #[test]
    fn acvp_siggen() {
        // tcId 160 (deterministic) and 474 (hedged) from NIST's ACVP server, with the SHA-256 of the expected signature.
        let vectors = [
            ("CA58593F2303FB6EAF4784AB999F13DA13A87CAE95364FB9A5D11BCFB9967396D4E33A6B717C95B9248FBA2ECDDA072EE8640389B0C5CC723BD07642F59F6357", "EBEE60C0E22046D478968A115C54AB447B1D8A9407D634DA348B1B8659272D1502AE626C7F3A609E3A0072E3DB9B8A7F38F5F053F200B14E5BDFFA42BF80D4EB7A66AC", "E7", None, "174d85454652fac6a43517dbc38012de37acf14ff603291ba754d46c4a0cc83a"),
            ("4085AA627900B840E149131467EE210A349DB60AD221A61D8F30C278B6219822A7C2591C9210FDFF46AEF06A5E85C67C37E9650533D3D5031144007DE6E0661D", "265C4F768725885441A70C6E3DE2D2CB18E56AC77AE4C4739EB27BB6DAE931D526249BFCCC1B89D776F16D495EF047E3A96884D19F", "0B", Some("6CAF778985EB529567F28E9AA0C9E482"), "a4907ba3b95b01ad46170e4810fa4928afe8b4098fce595dc63c7d509594a5a7"),
        ];
        for (sk, ctx, msg, rnd, sig_hash) in vectors {
            let rnd = rnd.map(hex);
            let rnd = rnd.as_deref().map(|rnd| rnd.try_into().unwrap());
            let sig = sign(hex(sk)[..].try_into().unwrap(), &hex(msg), &hex(ctx), rnd).unwrap();
            assert_eq!(Sha256::digest(&sig[..])[..], hex(sig_hash)[..]);
        }
    }

    #[test]
    fn acvp_sigver() {
        for line in include_str!("../testvectors/acvp-sigver.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            let fields: Vec<&str> = line.split(' ').collect();
            let field = |i: usize| {
                if fields[i] == "-" {
                    vec![]
                } else {
                    hex(fields[i])
                }
            };
            let pk = field(2);
            let valid = verify(pk[..].try_into().unwrap(), &field(3), &field(4), &field(5));
            assert_eq!(valid, fields[1] == "1", "tcId {}", fields[0]);
        }
    }

    #[test]
    fn second_pass_catches_differences() {
        let (sk, pk) = keypair(&[7; SEED_BYTES]);
        let other = sign(&sk, b"msg", b"", Some(&[2; N])).unwrap();
        assert!(verify(&pk, b"msg", b"", &other[..]));
        FAULT.with(|f| f.set(Some(other)));
        let mut sig = [0u8; SIGNATURE_BYTES];
        assert!(!sign_into(&mut sig, &sk, b"msg", b"", &[1; N]));
        assert!(sig.iter().all(|&b| b == 0));
    }

    #[test]
    fn damaged_keys_are_rejected() {
        let (sk, _) = keypair(&[7; SEED_BYTES]);
        let rnd = [1; N];
        // SK.prf is skipped: damaging it still gives valid signatures.
        for i in [0, 2 * N, SECRETKEY_BYTES - 1] {
            let mut damaged = sk;
            damaged[i] ^= 1;
            let mut sig = [0u8; SIGNATURE_BYTES];
            let mut writer = SigWriter {
                sig: &mut sig,
                compare_only: false,
                diff: 0,
            };
            assert!(!sign_pass(&mut writer, &damaged, b"msg", b"", &rnd));
            assert!(!sign_into(&mut sig, &damaged, b"msg", b"", &rnd));
            assert!(sig.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn contexts_and_lengths() {
        let (sk, pk) = keypair(&[7; SEED_BYTES]);
        let long_ctx = [b'c'; CONTEXT_MAX_BYTES + 1];
        for ctx in [&b""[..], b"minisign", &long_ctx[..CONTEXT_MAX_BYTES]] {
            let sig = sign(&sk, b"msg", ctx, None).unwrap();
            assert!(verify(&pk, b"msg", ctx, &sig[..]));
            assert!(!verify(&pk, b"msh", ctx, &sig[..]));
            assert!(!verify(&pk, b"msg", b"other", &sig[..]));
            assert!(!verify(&pk, b"msg", ctx, &sig[1..]));
            assert!(!verify(&pk, b"msg", ctx, &[&sig[..], &[0]].concat()));
            assert!(!verify(&pk, b"msg", &long_ctx, &sig[..]));
            for i in [0, N, 2 * N, HT_SIG_OFFSET, SIGNATURE_BYTES - 1] {
                let mut modified = *sig;
                modified[i] ^= 1;
                assert!(!verify(&pk, b"msg", ctx, &modified));
            }
        }
        assert!(sign(&sk, b"msg", &long_ctx, None).is_none());
    }
}
