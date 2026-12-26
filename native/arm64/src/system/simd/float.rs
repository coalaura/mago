//! Scalar lane semantics shared by A64 floating-point and Advanced SIMD.
//! Work on bit patterns so a host conversion cannot quiet a signaling NaN,
//! change the rounding direction or leak the host's exception state.
use super::{FPCR_DN, FPCR_FZ, FPCR_FZ16};
use super::{FPSR_DZC, FPSR_IDC, FPSR_IOC, FPSR_IXC, FPSR_OFC, FPSR_UFC};
use std::cmp::Ordering;

pub(super) const BF: Format = Format::new(16, 7);
pub(super) const H: Format = Format::new(16, 10);
pub(super) const S: Format = Format::new(32, 23);
pub(super) const D: Format = Format::new(64, 52);

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Round {
    Even,
    Up,
    Down,
    Zero,
    Away,
    Odd,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Op {
    Add,
    Sub,
    Mul,
    Div,
    NegMul,
    MulX,
    AbsDiff,
    Fma,
    Fms,
    Min,
    Max,
    MinNum,
    MaxNum,
    Sqrt,
    Abs,
    Neg,
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
    AbsGe,
    AbsGt,
    Integral(Round, bool),
    RecipStep,
    SqrtStep,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Format {
    pub bits: u32,
    frac: u32,
    pub sign: u64,
    inf: u64,
}

impl Format {
    const fn new(bits: u32, frac: u32) -> Self {
        let sign = 1 << (bits - 1);
        Self {
            bits,
            frac,
            sign,
            inf: sign - (1 << frac),
        }
    }

    fn mask(self) -> u64 {
        self.sign | (self.sign - 1)
    }

    pub fn lane(self, vector: u128, index: u32) -> u64 {
        (vector >> (self.bits * index)) as u64 & self.mask()
    }

    fn bias(self) -> i32 {
        (self.inf >> (self.frac + 1)) as i32
    }

    fn quiet(self) -> u64 {
        1 << (self.frac - 1)
    }

    pub fn abs(self, x: u64) -> u64 {
        x & (self.sign - 1)
    }

    fn nan(self, x: u64) -> bool {
        self.abs(x) > self.inf
    }

    fn signaling(self, x: u64) -> bool {
        self.nan(x) && x & self.quiet() == 0
    }

    fn signed(self, negative: bool) -> u64 {
        if negative { self.sign } else { 0 }
    }

    fn finite(self, x: u64) -> Finite {
        let field = (self.abs(x) >> self.frac) as i32;
        let hidden = 1u64 << self.frac;
        let sig = (x & (hidden - 1)) | if field == 0 { 0 } else { hidden };
        Finite {
            neg: x & self.sign != 0,
            sig: sig.into(),
            exp: field.max(1) - self.bias() - self.frac as i32,
        }
    }
}

// Value = (-1)^neg * sig * 2^exp. A binary64 product needs at most 106 bits.
// Leave the product unrounded until the end of a fused multiply-add.
#[derive(Clone, Copy)]
struct Finite {
    neg: bool,
    sig: u128,
    exp: i32,
}

impl Finite {
    fn product(self, b: Self) -> Self {
        Self {
            neg: self.neg != b.neg,
            sig: self.sig * b.sig,
            exp: self.exp + b.exp,
        }
    }

    fn add(self, b: Self, mode: Round) -> Self {
        if self.sig == 0 {
            if b.sig != 0 {
                return b;
            }

            // Opposite signed zeros cancel to -0 only when rounding down.
            let neg = if self.neg == b.neg {
                self.neg
            } else {
                mode == Round::Down
            };
            return Self { neg, ..self };
        }

        if b.sig == 0 {
            return self;
        }

        // Align the leading operand at bit 125, keeping a carry bit and a
        // sticky low bit for very different exponents.
        let top = |v: Self| v.exp + v.sig.ilog2() as i32;
        let exp = top(self).max(top(b)) - 125;
        let align = |v: Self| {
            let shift = v.exp - exp;
            let sig = if shift >= 0 {
                v.sig << shift
            } else {
                let n = (-shift).min(127);
                (v.sig >> n) | u128::from(v.sig << (128 - n) != 0)
            };
            if v.neg { -(sig as i128) } else { sig as i128 }
        };
        let sum = align(self) + align(b);
        Self {
            neg: sum < 0 || (sum == 0 && mode == Round::Down),
            sig: sum.unsigned_abs(),
            exp,
        }
    }

    fn quotient(self, b: Self) -> Self {
        let shift = 63 + b.sig.ilog2() - self.sig.ilog2();
        let dividend = self.sig << shift;
        let sig = (dividend / b.sig) | u128::from(!dividend.is_multiple_of(b.sig));
        Self {
            neg: self.neg != b.neg,
            sig,
            exp: self.exp - b.exp - shift as i32,
        }
    }

    fn sqrt(self) -> Self {
        let shift = 124 - self.sig.ilog2() as i32;
        let shift = shift + ((self.exp - shift) & 1);
        let radicand = self.sig << shift;
        let root = radicand.isqrt();
        Self {
            neg: false,
            sig: root | u128::from(root * root != radicand),
            exp: (self.exp - shift) / 2,
        }
    }

    // Round at the specified binary place. The caller handles exponent range.
    fn round(self, place: i32, mode: Round) -> (u128, bool) {
        let shift = place - self.exp;
        if shift <= 0 {
            return (self.sig << (-shift), false);
        }
        let (whole, tail, half) = if shift >= 128 {
            (0, self.sig, 1 << 127)
        } else {
            (
                self.sig >> shift,
                self.sig & ((1 << shift) - 1),
                1 << (shift - 1),
            )
        };
        if tail == 0 {
            return (whole, false);
        }
        let up = match mode {
            Round::Even => tail > half || (tail == half && whole & 1 != 0),
            Round::Away => tail >= half,
            Round::Zero => false,
            Round::Up => !self.neg,
            Round::Down => self.neg,
            Round::Odd => whole & 1 == 0,
        };
        (whole + u128::from(up), true)
    }
}

pub(super) struct Env {
    pub ctrl: u64,
    pub flags: u64,
}

impl Env {
    pub fn rounding(&self) -> Round {
        match (self.ctrl >> 22) & 3 {
            0 => Round::Even,
            1 => Round::Up,
            2 => Round::Down,
            _ => Round::Zero,
        }
    }

    fn flush(&self, f: Format) -> bool {
        let flag = if f == H { FPCR_FZ16 } else { FPCR_FZ };
        self.ctrl & flag != 0
    }

    fn input(&mut self, f: Format, x: u64) -> u64 {
        let abs = f.abs(x);
        if self.flush(f) && abs != 0 && abs < 1 << f.frac {
            if f != H {
                self.flags |= FPSR_IDC;
            }
            return x & f.sign;
        }
        x
    }

    fn encode(&mut self, f: Format, x: Finite, mode: Round) -> u64 {
        self.encode_with_flush(f, x, mode, self.flush(f))
    }

    fn encode_with_flush(&mut self, f: Format, x: Finite, mode: Round, flush: bool) -> u64 {
        let sign = f.signed(x.neg);
        if x.sig == 0 {
            return sign;
        }

        let bias = f.bias();
        let exponent = x.exp + x.sig.ilog2() as i32;
        let tiny = exponent < 1 - bias;
        if tiny && flush {
            self.flags |= FPSR_UFC;
            return sign;
        }

        let exp = exponent.max(1 - bias);
        let (sig, inexact) = x.round(exp - f.frac as i32, mode);
        if inexact {
            self.flags |= FPSR_IXC | if tiny { FPSR_UFC } else { 0 };
        }

        // Adding the implicit bit also carries into the next exponent on a tie.
        let raw = (((exp + bias - 1) as u64) << f.frac) + sig as u64;
        if raw >= f.inf {
            self.flags |= FPSR_OFC | FPSR_IXC;
            let infinity = match mode {
                Round::Up => !x.neg,
                Round::Down => x.neg,
                Round::Zero | Round::Odd => false,
                _ => true,
            };
            return sign | (f.inf - u64::from(!infinity));
        }
        sign | raw
    }

    fn invalid(&mut self, f: Format) -> u64 {
        self.flags |= FPSR_IOC;
        f.inf | f.quiet()
    }

    fn propagate(&mut self, f: Format, values: &[u64]) -> u64 {
        let mut first = None;
        for &v in values {
            if f.signaling(v) {
                self.flags |= FPSR_IOC;
                first = Some(v);
                break;
            }
            if f.nan(v) {
                first.get_or_insert(v);
            }
        }
        if self.ctrl & FPCR_DN != 0 {
            return f.inf | f.quiet();
        }
        first.unwrap_or(f.inf) | f.quiet()
    }

    pub fn compare(&mut self, f: Format, a: u64, b: u64, signal: bool) -> Option<Ordering> {
        let a = self.input(f, a);
        let b = self.input(f, b);
        if f.nan(a) || f.nan(b) {
            if signal || f.signaling(a) || f.signaling(b) {
                self.flags |= FPSR_IOC;
            }
            return None;
        }
        if f.abs(a) == 0 && f.abs(b) == 0 {
            return Some(Ordering::Equal);
        }
        let key = |v: u64| {
            if v & f.sign == 0 {
                v | f.sign
            } else {
                !v & f.mask()
            }
        };
        Some(key(a).cmp(&key(b)))
    }

    pub fn convert(&mut self, src: Format, dst: Format, v: u64, mode: Round) -> u64 {
        // FZ16 applies to half arithmetic, not conversions between FP formats.
        let v = if src == H { v } else { self.input(src, v) };
        if src.nan(v) {
            let nan = self.propagate(src, &[v]);
            let payload = ((nan & (src.quiet() * 2 - 1)) << (64 - src.frac)) >> (64 - dst.frac);
            return dst.signed(nan & src.sign != 0) | dst.inf | payload;
        }
        if src.abs(v) == src.inf {
            return dst.signed(v & src.sign != 0) | dst.inf;
        }

        let flush = dst != H && self.flush(dst);
        self.encode_with_flush(dst, src.finite(v), mode, flush)
    }

    pub fn integer_to_float(&mut self, dst: Format, value: i128, scale: i32) -> u64 {
        let input = Finite {
            neg: value < 0,
            sig: value.unsigned_abs(),
            exp: -scale,
        };
        self.encode(dst, input, self.rounding())
    }

    pub fn float_to_integer(
        &mut self,
        f: Format,
        v: u64,
        width: u32,
        unsigned: bool,
        mode: Round,
        scale: i32,
    ) -> u64 {
        let v = self.input(f, v);
        if f.nan(v) {
            self.flags |= FPSR_IOC;
            return 0;
        }
        let mut x = f.finite(v);
        x.exp += scale;
        if x.sig == 0 {
            return 0;
        }
        let limit = 1u128 << (width - u32::from(!unsigned));
        let (mag, inexact) = if x.exp + x.sig.ilog2() as i32 > 64 || f.abs(v) == f.inf {
            (limit + 1, false)
        } else {
            x.round(0, mode)
        };

        let max = match (x.neg, unsigned) {
            (false, _) => limit - 1,
            (true, true) => 0,
            (true, false) => limit,
        };

        if mag > max {
            self.flags |= FPSR_IOC;
        } else if inexact {
            self.flags |= FPSR_IXC;
        }

        let magnitude = mag.min(max) as u64;
        let result = if x.neg {
            magnitude.wrapping_neg()
        } else {
            magnitude
        };
        result & (u64::MAX >> (64 - width))
    }

    // The architectural estimates sample the midpoint of a fixed-point
    // bin. Compute the nearest 9-bit result without host floating point.
    pub fn estimate_bits(bin: u32, sqrt: bool) -> u32 {
        if sqrt {
            if bin < 128 {
                return 511;
            }
            // [1/4,1/2) and [1/2,1) each use 128 bins.
            let midpoint = if bin < 256 {
                2 * bin + 1
            } else {
                2 * (bin | 1)
            };
            ((1u32 << 28) / midpoint).isqrt().div_ceil(2)
        } else if bin >= 256 {
            ((1u32 << 19) / (2 * bin + 1)).div_ceil(2)
        } else {
            511
        }
    }

    pub fn estimate(&mut self, f: Format, a: u64, sqrt: bool, exponent_only: bool) -> u64 {
        let a = self.input(f, a);
        let x = f.abs(a);
        let sign = a & f.sign;
        if f.nan(a) {
            return self.propagate(f, &[a]);
        }

        if exponent_only {
            let exponent = if x < 1 << f.frac {
                f.inf - (1 << f.frac)
            } else {
                f.inf & !x
            };
            return sign | exponent;
        }

        if x == 0 {
            self.flags |= FPSR_DZC;
            return sign | f.inf;
        }
        if sqrt && sign != 0 {
            return self.invalid(f);
        }
        if x == f.inf {
            return sign;
        }

        let value = f.finite(a);
        let top = value.sig.ilog2();
        let exponent = value.exp + top as i32;
        let quarter = sqrt && exponent & 1 == 0;
        let bin = ((value.sig << 8) >> (top + u32::from(quarter))) as u32;
        let exp = if sqrt { -(exponent >> 1) - 9 } else { -exponent - 9 };
        let estimate = Finite {
            neg: value.neg,
            sig: Self::estimate_bits(bin, sqrt).into(),
            exp,
        };
        self.encode(f, estimate, self.rounding())
    }

    // FEAT_FP16FML widens without rounding or quieting signaling operands.
    pub fn widen_half(&mut self, x: u64) -> u64 {
        let v = self.input(H, x);
        if H.nan(v) {
            return S.signed(v & H.sign != 0) | S.inf | ((v & 1023) << 13);
        }
        self.convert(H, S, v, Round::Even)
    }

    pub fn round_in_range(&mut self, f: Format, a: u64, bits: u32, exact: bool) -> u64 {
        let a = self.input(f, a);
        let mode = if exact { self.rounding() } else { Round::Zero };
        let limit = (f.bias() as u64 + u64::from(bits) - 1) << f.frac;
        let too_large = |v: u64| f.abs(v) > limit || v == limit;
        if !too_large(a) {
            let flags = self.flags;
            let rounded = self.eval(f, Op::Integral(mode, true), a, 0, 0);
            if !too_large(rounded) {
                return rounded;
            }
            self.flags = flags;
        }
        self.flags |= FPSR_IOC;
        limit | f.sign
    }

    // JavaScript conversion truncates and wraps modulo 2^32. It also sets
    // Z for an exact signed conversion, with negative zero treated as inexact.
    pub fn javascript_int(&mut self, a: u64) -> (u32, bool) {
        let original = a;
        let a = self.input(D, a);
        let v = D.finite(a);
        if D.abs(a) >= D.inf {
            self.flags |= FPSR_IOC;
            return (0, false);
        }
        if v.exp >= 0 {
            self.flags |= FPSR_IOC;
            let n = if v.exp >= 32 {
                0
            } else {
                (v.sig << v.exp) as u32
            };
            return (if v.neg { n.wrapping_neg() } else { n }, false);
        }
        let (mag, inexact) = v.round(0, Round::Zero);
        let n = if v.neg { -(mag as i128) } else { mag as i128 };
        let overflow = i32::try_from(n).is_err();
        if overflow {
            self.flags |= FPSR_IOC;
        } else if inexact {
            self.flags |= FPSR_IXC;
        }

        let exact = !overflow && !inexact && original == a && a != D.sign;
        (n as u32, exact)
    }

    fn fused(&mut self, f: Format, a: u64, b: u64, c: u64, halve: bool) -> u64 {
        let mode = self.rounding();
        let inf = f.abs(a) == f.inf || f.abs(b) == f.inf;
        if inf && (f.abs(a) == 0 || f.abs(b) == 0) && !f.signaling(c) {
            return self.invalid(f);
        }
        if f.nan(a) || f.nan(b) || f.nan(c) {
            return self.propagate(f, &[c, a, b]);
        }
        let sign = (a ^ b) & f.sign;
        if inf {
            if f.abs(c) == f.inf && c & f.sign != sign {
                return self.invalid(f);
            }
            return sign | f.inf;
        }
        if f.abs(c) == f.inf {
            return c;
        }
        let mut sum = f.finite(a).product(f.finite(b)).add(f.finite(c), mode);
        sum.exp -= i32::from(halve);
        self.encode(f, sum, mode)
    }

    fn compare_mask(&mut self, f: Format, op: Op, a: u64, b: u64) -> u64 {
        use Op::*;
        use Ordering::*;

        let (x, y) = if matches!(op, AbsGe | AbsGt) {
            (f.abs(a), f.abs(b))
        } else {
            (a, b)
        };
        let order = self.compare(f, x, y, op != Eq);
        let matches = match op {
            Eq => order == Some(Equal),
            Ge | AbsGe => matches!(order, Some(Greater | Equal)),
            Gt | AbsGt => order == Some(Greater),
            Le => matches!(order, Some(Less | Equal)),
            Lt => order == Some(Less),
            _ => unreachable!(),
        };
        if matches { f.mask() } else { 0 }
    }

    fn multiply(&mut self, f: Format, op: Op, a: u64, b: u64) -> u64 {
        let x = f.abs(a);
        let y = f.abs(b);
        if x != f.inf && y != f.inf {
            let product = f.finite(a).product(f.finite(b));
            return self.encode(f, product, self.rounding());
        }

        let sign = (a ^ b) & f.sign;
        if x != 0 && y != 0 {
            return sign | f.inf;
        }

        // FMULX defines zero times infinity as signed 2.0.
        if op == Op::MulX {
            return sign | (((f.bias() + 1) as u64) << f.frac);
        }
        self.invalid(f)
    }

    pub fn eval(&mut self, f: Format, op: Op, a: u64, b: u64, c: u64) -> u64 {
        use Op::*;

        // Bitwise instructions do not process denormals or quiet NaNs.
        match op {
            Abs => return f.abs(a),
            Neg => return a ^ f.sign,
            Eq | Ge | Gt | Le | Lt | AbsGe | AbsGt => {
                return self.compare_mask(f, op, a, b);
            }
            _ => {}
        }

        let a = self.input(f, a);
        let b = self.input(f, b);
        if matches!(op, Fma | Fms) {
            let c = self.input(f, c);
            return self.fused(f, if op == Fms { a ^ f.sign } else { a }, b, c, false);
        }

        let x = f.abs(a);
        let y = f.abs(b);
        if matches!(op, RecipStep | SqrtStep) {
            let half = op == SqrtStep;
            let two = ((f.bias() + 1) as u64) << f.frac;
            if (x == 0 && y == f.inf) || (x == f.inf && y == 0) {
                return if half { two - f.quiet() } else { two };
            }
            let addend = if half { two | f.quiet() } else { two };
            return self.fused(f, a ^ f.sign, b, addend, half);
        }

        if f.nan(a) || f.nan(b) {
            let numeric = matches!(op, MinNum | MaxNum) && f.nan(a) != f.nan(b);
            if numeric && !f.signaling(a) && !f.signaling(b) {
                return if f.nan(a) { b } else { a };
            }

            let nan = self.propagate(f, &[a, b]);
            return match op {
                NegMul => nan ^ f.sign,
                AbsDiff => f.abs(nan),
                _ => nan,
            };
        }

        let mode = self.rounding();
        match op {
            Min | Max | MinNum | MaxNum => {
                let min = matches!(op, Min | MinNum);
                if x == 0 && y == 0 {
                    return if min { a | b } else { a & b };
                }
                let less = self.compare(f, a, b, false) == Some(Ordering::Less);
                if less == min { a } else { b }
            }
            Integral(round, exact) => {
                let value = f.finite(a);
                if x == f.inf || value.exp >= 0 {
                    return a;
                }
                let (sig, inexact) = value.round(0, round);
                if inexact && exact {
                    self.flags |= FPSR_IXC;
                }
                let rounded = Finite {
                    sig,
                    exp: 0,
                    ..value
                };
                self.encode(f, rounded, mode)
            }
            Sqrt => {
                if x == 0 {
                    return a;
                }
                if a & f.sign != 0 {
                    return self.invalid(f);
                }
                if x == f.inf {
                    return a;
                }
                self.encode(f, f.finite(a).sqrt(), mode)
            }
            Mul | MulX | NegMul => {
                let result = self.multiply(f, op, a, b);
                if op == NegMul {
                    result ^ f.sign
                } else {
                    result
                }
            }
            Div => {
                let sign = (a ^ b) & f.sign;
                if (x == 0 && y == 0) || (x == f.inf && y == f.inf) {
                    return self.invalid(f);
                }
                if x == f.inf {
                    return sign | f.inf;
                }
                if y == 0 {
                    self.flags |= FPSR_DZC;
                    return sign | f.inf;
                }
                if x == 0 || y == f.inf {
                    return sign;
                }
                self.encode(f, f.finite(a).quotient(f.finite(b)), mode)
            }
            Add | Sub | AbsDiff => {
                let b = if op == Add { b } else { b ^ f.sign };
                let result = if x == f.inf && y == f.inf && a != b {
                    self.invalid(f)
                } else if x == f.inf {
                    a
                } else if y == f.inf {
                    b
                } else {
                    self.encode(f, f.finite(a).add(f.finite(b), mode), mode)
                };
                if op == AbsDiff { f.abs(result) } else { result }
            }
            _ => unreachable!(),
        }
    }
}
