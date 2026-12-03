//! Development helper for gen_tables.py. Query a locally installed Windows BCPack codec.
//! Only the entropy coder is shared with TuxBox. Neither query uses its block decoder or tables.
#[cfg(windows)]
mod windows {
    use std::collections::VecDeque;
    use std::ffi::{OsStr, c_void};
    use std::io::{self, BufRead, Write};
    use std::os::windows::ffi::OsStrExt;
    use tuxbox_xcrdapi_codec::{lanes, models, rans::Models, record::Format};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }
    type Compress = unsafe extern "C" fn(usize, *mut usize, *mut u8, usize, *const u8, usize) -> i32;
    type Decompress = unsafe extern "C" fn(usize, *mut u8, usize, *const u8, usize) -> i32;

    struct Oracle {
        compress: Compress,
        decompress: Decompress,
        models: Models,
    }

    impl Oracle {
        fn load(path: &OsStr) -> Result<Self, String> {
            let wide: Vec<_> = path.encode_wide().chain([0]).collect();
            // SAFETY: wide is NUL-terminated. Keep the module loaded for the process lifetime.
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if module.is_null() {
                return Err(format!("loading BCPack: {}", io::Error::last_os_error()));
            }
            // SAFETY: both names are static C strings and the module is live.
            let (pack, unpack) = unsafe {
                (
                    GetProcAddress(module, c"BCPackCompress".as_ptr().cast()),
                    GetProcAddress(module, c"BCPackDecompress".as_ptr().cast()),
                )
            };
            if pack.is_null() || unpack.is_null() {
                return Err("BCPack exports missing".into());
            }
            // SAFETY: these are the signatures of the named exports in the PC tools BCPack.h.
            let (compress, decompress) = unsafe {
                (
                    std::mem::transmute::<*mut c_void, Compress>(pack),
                    std::mem::transmute::<*mut c_void, Decompress>(unpack),
                )
            };
            Ok(Self { compress, decompress, models: models::silicon_rans() })
        }

        fn control(&self, header: u32) -> Result<Vec<u8>, String> {
            // A repeated synthetic BC7 block compresses well even for rarely used headers.
            let mut block = [0; 16];
            block[..4].copy_from_slice(&header.to_le_bytes());
            let input = block.repeat(1024);
            let mut packed = vec![0; 2 * input.len()];
            let mut used = 0;
            // SAFETY: each pointer identifies a live buffer of the advertised size.
            let hr = unsafe {
                (self.compress)(7, &mut used, packed.as_mut_ptr(), packed.len(), input.as_ptr(), input.len())
            };
            if hr < 0 || used > packed.len() {
                return Err(format!("BC7 compression returned {hr:#x}, size {used}"));
            }
            let lanes = Format::Bc7.symbols(&packed[..used], input.len()).map_err(|e| format!("BC7 entropy: {e:?}"))?;
            let controls = lanes.lane(15);
            if !controls.chunks_exact(2).all(|pair| pair == &controls[..2]) {
                return Err("inconsistent control for identical blocks".into());
            }
            Ok(vec![controls[0] as u8, controls[1] as u8])
        }

        fn decode(&self, mode: u8, symbols: &[u8]) -> Result<Vec<u8>, String> {
            let format = Format::from_mode(mode.into()).ok_or("unknown format")?;
            let per = format.block_bytes() / 8;
            if symbols.len() != per * format.widths().len() {
                return Err("expected one block of lane symbols".into());
            }
            let mut source = Feeder::default();
            // Two identical sets of residual symbols put the measured block first. One
            // uniform-model fragment per lane keeps the stream independent of model fitting.
            for (&width, pair) in format.widths().iter().zip(symbols.chunks_exact(per)) {
                let frequency = 1u64 << (16 - width);
                let mut state = 1u64 << 24;
                let mut payload = Vec::new();
                for &s in pair.iter().rev().cycle().take(2 * per) {
                    if u16::from(s) >= 1 << width {
                        return Err("symbol too wide".into());
                    }
                    // Slot zero is reserved in the silicon-rANS model.
                    let (start, freq) = if s == 0 { (1, frequency - 1) } else { (u64::from(s) * frequency, frequency) };
                    while state >= freq << 16 {
                        payload.push(state as u8);
                        state >>= 8;
                    }
                    state = ((state / freq) << 16) + state % freq + start;
                }
                payload.extend_from_slice(&u32::try_from(state).map_err(|_| "rANS state overflow")?.to_le_bytes());
                let mut bytes =
                    VecDeque::from([0x10, u8::try_from(payload.len() - 1).map_err(|_| "fragment too long")?]);
                bytes.extend(payload.into_iter().rev());
                source.lanes.push(bytes);
            }
            lanes::decode(&mut source, format.widths(), 2 * per, &self.models)
                .map_err(|e| format!("interleaving: {e:?}"))?;
            if !source.lanes.iter().all(VecDeque::is_empty) {
                return Err("fragment bytes left over".into());
            }
            let mut blocks = vec![0; 2 * format.block_bytes()];
            // SAFETY: the input is a complete synthetic stream and the output holds two blocks.
            let hr = unsafe {
                (self.decompress)(
                    mode.into(),
                    blocks.as_mut_ptr(),
                    blocks.len(),
                    source.packed.as_ptr(),
                    source.packed.len(),
                )
            };
            if hr < 0 {
                return Err(format!("BC{mode} decompression returned {hr:#x}"));
            }
            blocks.truncate(format.block_bytes());
            Ok(blocks)
        }
    }

    #[derive(Default)]
    struct Feeder {
        lanes: Vec<VecDeque<u8>>,
        packed: Vec<u8>,
    }

    impl lanes::Source for Feeder {
        fn next(&mut self, lane: usize) -> Option<u8> {
            let byte = self.lanes[lane].pop_front()?;
            self.packed.push(byte);
            Some(byte)
        }
    }

    pub(super) fn run() -> Result<(), String> {
        let path = std::env::args_os().nth(1).ok_or("expected the path to the PC BCPack DLL")?;
        let oracle = Oracle::load(&path)?;
        let mut output = io::BufWriter::new(io::stdout().lock());
        for line in io::stdin().lock().lines() {
            let line = line.map_err(|e| e.to_string())?;
            let (kind, arg) = line.split_once(' ').ok_or("expected a query and argument")?;
            let result = if kind == "control" {
                oracle.control(arg.parse().map_err(|_| "invalid BC7 header")?)?
            } else {
                let bytes = arg.as_bytes().chunks_exact(2);
                if !bytes.remainder().is_empty() {
                    return Err("incomplete hex byte".into());
                }
                let symbols: Result<Vec<_>, _> = bytes
                    .map(|s| {
                        u8::from_str_radix(std::str::from_utf8(s).map_err(|_| "invalid hex")?, 16)
                            .map_err(|_| "invalid hex")
                    })
                    .collect();
                oracle.decode(kind.parse().map_err(|_| "invalid format")?, &symbols?)?
            };
            for b in result {
                write!(output, "{b:02x}").map_err(|e| e.to_string())?;
            }
            writeln!(output).map_err(|e| e.to_string())?;
        }
        output.flush().map_err(|e| e.to_string())
    }
}

#[cfg(windows)]
fn main() -> Result<(), String> {
    windows::run()
}

#[cfg(not(windows))]
fn main() -> Result<(), String> {
    Err("the reference codec requires a Windows build of table_probe".into())
}
