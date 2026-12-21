//! OpenCL 1.2 calls for the fixed figure kernels.
use super::{THUMBNAIL_SIZE, ThumbnailBounds};
use anyhow::{Context, Result, bail, ensure};
use image::RgbImage;
use std::{
    cell::RefCell,
    ffi::{CStr, c_char, c_void},
    mem::{size_of, size_of_val},
    ptr::{null, null_mut},
};

type Raw = *mut c_void;
type Release = unsafe extern "system" fn(Raw) -> i32;
type ContextCallback = unsafe extern "system" fn(*const c_char, *const c_void, usize, Raw);
type BuildCallback = unsafe extern "system" fn(Raw, Raw);
const DEVICE_GPU: u64 = 1 << 2;
const DEVICE_NAME: u32 = 0x102b;
const READ_WRITE: u64 = 1;
const READ_ONLY_COPY: u64 = (1 << 2) | (1 << 5);

fn check(code: i32, operation: &str) -> Result<()> {
    ensure!(code == 0, "OpenCL {operation} failed ({code})");
    Ok(())
}

// Declarations follow the 1.2 header. They include the Windows calling convention.
macro_rules! api {
    ($($name:ident => $symbol:ident: fn($($arg:ty),*) -> $res:ty),* $(,)?) => {
        struct Api {
            _library: Library,
            $($name: unsafe extern "system" fn($($arg),*) -> $res,)*
        }

        impl Api {
            fn load() -> Result<Self> {
                let library = Library::load()?;
                Ok(Self {
                    $($name: library.symbol(concat!(stringify!($symbol), "\0").as_bytes())?,)*
                    _library: library,
                })
            }
        }
    }
}

api! {
    get_platform_ids => clGetPlatformIDs: fn(u32, *mut Raw, *mut u32) -> i32,
    get_device_ids => clGetDeviceIDs: fn(Raw, u64, u32, *mut Raw, *mut u32) -> i32,
    get_device_info => clGetDeviceInfo: fn(Raw, u32, usize, Raw, *mut usize) -> i32,
    create_context => clCreateContext: fn(*const isize, u32, *const Raw, Option<ContextCallback>, Raw, *mut i32) -> Raw,
    create_command_queue => clCreateCommandQueue: fn(Raw, Raw, u64, *mut i32) -> Raw,
    create_program_with_source => clCreateProgramWithSource: fn(Raw, u32, *const *const c_char, *const usize, *mut i32) -> Raw,
    build_program => clBuildProgram: fn(Raw, u32, *const Raw, *const c_char, Option<BuildCallback>, Raw) -> i32,
    create_kernel => clCreateKernel: fn(Raw, *const c_char, *mut i32) -> Raw,
    create_buffer => clCreateBuffer: fn(Raw, u64, usize, Raw, *mut i32) -> Raw,
    set_kernel_arg => clSetKernelArg: fn(Raw, u32, usize, *const c_void) -> i32,
    enqueue_ndrange_kernel => clEnqueueNDRangeKernel: fn(Raw, Raw, u32, *const usize, *const usize, *const usize, u32, *const Raw, *mut Raw) -> i32,
    enqueue_read_buffer => clEnqueueReadBuffer: fn(Raw, Raw, u32, usize, usize, Raw, u32, *const Raw, *mut Raw) -> i32,
    release_context => clReleaseContext: fn(Raw) -> i32,
    release_command_queue => clReleaseCommandQueue: fn(Raw) -> i32,
    release_program => clReleaseProgram: fn(Raw) -> i32,
    release_kernel => clReleaseKernel: fn(Raw) -> i32,
    release_mem_object => clReleaseMemObject: fn(Raw) -> i32,
}

struct Library(Raw);
impl Library {
    fn load() -> Result<Self> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::{
                LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
                SystemInformation::GetSystemDirectoryW,
            };
            let mut path = [0u16; 32768];
            // SAFETY: path is writable for the indicated number of UTF-16 elements.
            let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) };
            ensure!(
                length > 0 && length < path.len() as u32,
                "system directory unavailable"
            );
            let mut path = path[..length as usize].to_vec();
            path.extend("\\OpenCL.dll\0".encode_utf16());
            // SAFETY: the NUL-terminated path was constructed from the OS system directory.
            let module =
                unsafe { LoadLibraryExW(path.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
            ensure!(
                !module.is_null(),
                "system OpenCL.dll unavailable ({})",
                std::io::Error::last_os_error()
            );
            Ok(Self(module))
        }
        #[cfg(target_os = "linux")]
        {
            // ICD libraries come from the system registry, never direct environment overrides.
            for key in [
                "OCL_ICD_VENDORS",
                "OCL_ICD_FILENAMES",
                "OPENCL_VENDOR_PATH",
                "OCL_ICD_LIBRARY",
                "OPENCL_LAYERS",
                "OPENCL_LAYER_PATH",
            ] {
                ensure!(
                    std::env::var_os(key).is_none(),
                    "{key} overrides the system OpenCL configuration"
                );
            }
            for path in [
                #[cfg(target_arch = "x86_64")]
                c"/usr/lib/x86_64-linux-gnu/libOpenCL.so.1",
                #[cfg(target_arch = "aarch64")]
                c"/usr/lib/aarch64-linux-gnu/libOpenCL.so.1",
                c"/usr/lib64/libOpenCL.so.1",
                c"/usr/lib/libOpenCL.so.1",
            ] {
                // SAFETY: the fixed absolute NUL-terminated path selects the OS ICD loader.
                let module =
                    unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
                if !module.is_null() {
                    return Ok(Self(module));
                }
            }
            bail!("system libOpenCL.so.1 unavailable")
        }
    }

    fn symbol<T: Copy>(&self, name: &[u8]) -> Result<T> {
        let name = CStr::from_bytes_with_nul(name)?;
        #[cfg(windows)]
        // SAFETY: self is the live system OpenCL DLL and name is a static export.
        let address = unsafe {
            windows_sys::Win32::System::LibraryLoader::GetProcAddress(self.0, name.as_ptr().cast())
        }
        .map_or(null_mut(), |function| function as Raw);
        #[cfg(target_os = "linux")]
        // SAFETY: self is the live system ICD library and name is a static export.
        let address = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        ensure!(
            !address.is_null(),
            "system OpenCL lacks {}",
            name.to_string_lossy()
        );
        ensure!(
            size_of::<T>() == size_of::<Raw>(),
            "OpenCL export pointer size mismatch"
        );
        // SAFETY: only the table above calls this private helper with the matching OpenCL signature.
        Ok(unsafe { std::mem::transmute_copy::<Raw, T>(&address) })
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: module is live and all OpenCL objects have already been dropped.
        unsafe {
            #[cfg(windows)]
            windows_sys::Win32::Foundation::FreeLibrary(self.0);
            #[cfg(target_os = "linux")]
            libc::dlclose(self.0);
        }
    }
}

struct Handle(Raw, Release);
impl Handle {
    fn new(raw: Raw, release: Release, code: i32, operation: &str) -> Result<Self> {
        check(code, operation)?;
        ensure!(!raw.is_null(), "OpenCL {operation} returned no object");
        Ok(Self(raw, release))
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this handle owns one live reference and the associated library outlives it.
        unsafe { (self.1)(self.0) };
    }
}

const SOURCE: &CStr = c"
__kernel void flatten(__global const uchar *rgba, __global uchar *rgb) {
    size_t pixel = get_global_id(0);
    uint alpha = rgba[4 * pixel + 3];
    for (uint channel = 0; channel < 3; channel++) {
        uint value = rgba[4 * pixel + channel];
        rgb[3 * pixel + channel] = (value * alpha + 255 * (255 - alpha) + 127) / 255;
    }
}

__kernel void thumbnail(__global const uchar *rgb, __global uchar *output,
                        __global const uint *xs, __global const uint *ys, uint width) {
    size_t pixel = get_global_id(0);
    size_t x = (pixel % 256) * 2;
    size_t y = (pixel / 256) * 2;
    uint count = (xs[x + 1] - xs[x]) * (ys[y + 1] - ys[y]);
    uint3 sum = (uint3)(0);
    for (uint row = ys[y]; row < ys[y + 1]; row++) {
        for (uint col = xs[x]; col < xs[x + 1]; col++) {
            sum += convert_uint3(vload3((size_t)row * width + col, rgb));
        }
    }
    vstore3(convert_uchar3((sum + count / 2) / count), pixel, output);
}
";

struct Device {
    // Drop kernels, queue and context before unloading the ICD.
    flatten: Handle,
    thumbnail: Handle,
    queue: Handle,
    context: Handle,
    api: Api,
    name: String,
}

impl Device {
    fn discover() -> Result<Self> {
        let api = Api::load()?;
        let mut count = 0;
        // SAFETY: the platform count pointer is writable and no platform buffer is provided.
        check(
            unsafe { (api.get_platform_ids)(0, null_mut(), &mut count) },
            "enumerate platforms",
        )?;
        ensure!(
            (1..=256).contains(&count),
            "OpenCL returned an unsupported platform count"
        );
        let mut platforms = vec![null_mut(); count as usize];
        // SAFETY: platforms has count writable entries.
        check(
            unsafe { (api.get_platform_ids)(count, platforms.as_mut_ptr(), null_mut()) },
            "list platforms",
        )?;
        for platform in platforms {
            let mut device = null_mut();
            // SAFETY: the platform came from the live ICD and device has room for one result.
            let status =
                unsafe { (api.get_device_ids)(platform, DEVICE_GPU, 1, &mut device, null_mut()) };
            if status == 0 && !device.is_null() {
                return Self::new(api, device);
            }
            if status != -1 {
                check(status, "list GPU devices")?;
            }
        }
        bail!("no OpenCL GPU is available")
    }

    fn new(api: Api, device: Raw) -> Result<Self> {
        let mut raw_name = [0u8; 1024];
        let mut size = 0;
        // SAFETY: device came from this ICD and both buffers are writable for their declared sizes.
        check(
            unsafe {
                (api.get_device_info)(
                    device,
                    DEVICE_NAME,
                    raw_name.len(),
                    raw_name.as_mut_ptr().cast(),
                    &mut size,
                )
            },
            "read GPU name",
        )?;
        let name = CStr::from_bytes_until_nul(&raw_name[..size.min(raw_name.len())])?
            .to_string_lossy()
            .chars()
            .map(|ch| if ch.is_control() { ' ' } else { ch })
            .take(120)
            .collect::<String>();
        let mut error = 0;
        // SAFETY: device is valid; the remaining pointers are null or live for the duration of each call.
        let context = Handle::new(
            unsafe { (api.create_context)(null(), 1, &device, None, null_mut(), &mut error) },
            api.release_context,
            error,
            "create context",
        )?;
        // SAFETY: context owns the selected device and error is writable.
        let queue = Handle::new(
            unsafe { (api.create_command_queue)(context.0, device, 0, &mut error) },
            api.release_command_queue,
            error,
            "create command queue",
        )?;
        // SAFETY: SOURCE is immutable and NUL-terminated for the OpenCL source reader.
        let program = Handle::new(
            unsafe {
                (api.create_program_with_source)(context.0, 1, &SOURCE.as_ptr(), null(), &mut error)
            },
            api.release_program,
            error,
            "create fixed program",
        )?;
        // SAFETY: program and device belong to context, with synchronous build and no callback.
        check(
            unsafe {
                (api.build_program)(
                    program.0,
                    1,
                    &device,
                    c"-cl-std=CL1.2".as_ptr(),
                    None,
                    null_mut(),
                )
            },
            "build fixed kernels",
        )?;
        let make_kernel = |name: &CStr| -> Result<Handle> {
            let mut error = 0;
            // SAFETY: the name is a NUL-terminated entry in the successfully built program.
            let kernel = unsafe { (api.create_kernel)(program.0, name.as_ptr(), &mut error) };
            Handle::new(kernel, api.release_kernel, error, "create kernel")
        };
        let flatten = make_kernel(c"flatten")?;
        let thumbnail = make_kernel(c"thumbnail")?;
        // Kernels retain their program. Release our explicit reference before moving the API.
        drop(program);
        Ok(Self {
            flatten,
            thumbnail,
            queue,
            context,
            api,
            name,
        })
    }

    fn input<T>(&self, data: &[T]) -> Result<Handle> {
        self.buffer(
            READ_ONLY_COPY,
            size_of_val(data),
            data.as_ptr().cast_mut().cast(),
        )
    }

    fn output(&self, bytes: usize) -> Result<Handle> {
        self.buffer(READ_WRITE, bytes, null_mut())
    }

    fn buffer(&self, flags: u64, bytes: usize, host: Raw) -> Result<Handle> {
        let mut error = 0;
        // SAFETY: callers pass null for device output or a live input whose bytes OpenCL copies.
        let raw =
            unsafe { (self.api.create_buffer)(self.context.0, flags, bytes, host, &mut error) };
        Handle::new(
            raw,
            self.api.release_mem_object,
            error,
            "allocate figure buffer",
        )
    }

    fn arg<T>(&self, kernel: &Handle, index: u32, value: &T) -> Result<()> {
        // SAFETY: callers pass an OpenCL buffer handle or a u32 matching the fixed source signature.
        check(
            unsafe {
                (self.api.set_kernel_arg)(
                    kernel.0,
                    index,
                    size_of::<T>(),
                    std::ptr::from_ref(value).cast(),
                )
            },
            "set kernel argument",
        )
    }

    fn execute(&self, kernel: &Handle, count: usize) -> Result<()> {
        // SAFETY: the kernel has all arguments set and its one-dimensional range matches the output buffer.
        check(
            unsafe {
                (self.api.enqueue_ndrange_kernel)(
                    self.queue.0,
                    kernel.0,
                    1,
                    null(),
                    &count,
                    null(),
                    0,
                    null(),
                    null_mut(),
                )
            },
            "dispatch figure kernel",
        )
    }

    fn read(&self, handle: &Handle, width: u32, height: u32) -> Result<RgbImage> {
        let mut bytes = vec![0u8; width as usize * height as usize * 3];
        // SAFETY: bytes has the exact allocation size of handle and this read blocks until complete.
        check(
            unsafe {
                (self.api.enqueue_read_buffer)(
                    self.queue.0,
                    handle.0,
                    1,
                    0,
                    bytes.len(),
                    bytes.as_mut_ptr().cast(),
                    0,
                    null(),
                    null_mut(),
                )
            },
            "read figure output",
        )?;
        RgbImage::from_raw(width, height, bytes).context("invalid OpenCL image dimensions")
    }

    fn process(
        &self,
        width: u32,
        height: u32,
        data: &[u8],
        rgba: bool,
        thumbnail: Option<ThumbnailBounds>,
    ) -> Result<(Option<RgbImage>, Option<RgbImage>)> {
        let count = u64::from(width) * u64::from(height);
        ensure!(
            (1..=crate::images::MAX_PIXELS).contains(&count),
            "unbounded GPU image"
        );
        let count = count as usize;
        ensure!(
            data.len() == count * if rgba { 4 } else { 3 },
            "invalid GPU image buffer"
        );
        let source = self.input(data)?;
        let flat;
        let rgb = if rgba {
            flat = self.output(count * 3)?;
            self.arg(&self.flatten, 0, &source.0)?;
            self.arg(&self.flatten, 1, &flat.0)?;
            self.execute(&self.flatten, count)?;
            &flat
        } else {
            &source
        };
        let preview = if let Some((xs, ys)) = thumbnail {
            let xs = self.input(&xs)?;
            let ys = self.input(&ys)?;
            let size = THUMBNAIL_SIZE as usize;
            let out = self.output(size * size * 3)?;
            self.arg(&self.thumbnail, 0, &rgb.0)?;
            self.arg(&self.thumbnail, 1, &out.0)?;
            self.arg(&self.thumbnail, 2, &xs.0)?;
            self.arg(&self.thumbnail, 3, &ys.0)?;
            self.arg(&self.thumbnail, 4, &width)?;
            self.execute(&self.thumbnail, size * size)?;
            Some(self.read(&out, THUMBNAIL_SIZE, THUMBNAIL_SIZE)?)
        } else {
            None
        };
        let flattened = rgba.then(|| self.read(rgb, width, height)).transpose()?;
        Ok((flattened, preview))
    }
}

#[derive(Default)]
enum Backend {
    #[default]
    Untried,
    Device(Box<Device>),
    Unavailable,
}

thread_local! {
    static BACKEND: RefCell<Backend> = const { RefCell::new(Backend::Untried) };
}

#[cfg(test)]
pub(super) fn unused() -> bool {
    BACKEND.with(|cache| matches!(*cache.borrow(), Backend::Untried))
}

#[cfg(test)]
thread_local! {
    static UNAVAILABLE_PROBES: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn simulate_unavailable() {
    UNAVAILABLE_PROBES.set(Some(0));
}

#[cfg(test)]
pub(super) fn simulated_probes() -> usize {
    UNAVAILABLE_PROBES.get().expect("GPU simulation enabled")
}

fn discover_device() -> Result<Device> {
    #[cfg(test)]
    if let Some(probes) = UNAVAILABLE_PROBES.get() {
        UNAVAILABLE_PROBES.set(Some(probes + 1));
        anyhow::bail!("fixture device unavailable");
    }
    Device::discover()
}

pub(super) fn process(
    width: u32,
    height: u32,
    data: &[u8],
    rgba: bool,
    thumbnail: Option<ThumbnailBounds>,
) -> Option<(Option<RgbImage>, Option<RgbImage>)> {
    BACKEND.with(|cache| {
        let mut backend = cache.borrow_mut();
        let first_use = matches!(*backend, Backend::Untried);
        let result = (|| {
            if first_use {
                *backend = Backend::Device(Box::new(discover_device()?));
            }
            let Backend::Device(device) = &*backend else {
                return Ok(None);
            };
            let output = device.process(width, height, data, rgba, thumbnail)?;
            if first_use {
                eprintln!("figures: compute=gpu device={}", device.name);
            }
            Ok::<_, anyhow::Error>(Some(output))
        })();
        match result {
            Ok(output) => output,
            Err(error) => {
                eprintln!("figures: compute=cpu reason={error:#}");
                *backend = Backend::Unavailable;
                None
            }
        }
    })
}

#[cfg(all(test, feature = "gpu-hardware-test"))]
mod tests {
    use super::*;
    use crate::images::compute::{boxes, flatten};
    use image::{Rgba, RgbaImage};

    // This test belongs on a runner with a real OpenCL GPU.
    #[test]
    fn gpu_pixels_and_thumbnail_match_cpu() -> Result<()> {
        let rgba = RgbaImage::from_fn(1381, 799, |x, y| {
            Rgba([x as u8, y as u8, (x ^ y) as u8, (x.wrapping_mul(y)) as u8])
        });
        let cpu = flatten(&rgba);
        let bounds = boxes(rgba.width()).zip(boxes(rgba.height()));
        let device = Device::discover()?;
        println!("OpenCL device: {}", device.name);
        let (gpu, preview) =
            device.process(rgba.width(), rgba.height(), rgba.as_raw(), true, bounds)?;
        assert_eq!(gpu, Some(cpu.clone()), "GPU {}", device.name);
        assert_eq!(
            preview,
            Some(image::imageops::thumbnail(
                &cpu,
                THUMBNAIL_SIZE,
                THUMBNAIL_SIZE
            ))
        );
        let (rgb, preview_only) =
            device.process(cpu.width(), cpu.height(), cpu.as_raw(), false, bounds)?;
        assert!(rgb.is_none());
        assert_eq!(preview_only, preview);
        Ok(())
    }
}
