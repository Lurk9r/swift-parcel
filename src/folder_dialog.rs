use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};

use anyhow::{Context, Result};
use windows::{
    Win32::{
        Foundation::{ERROR_CANCELLED, HWND},
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree, CoUninitialize,
        },
        UI::Shell::{
            FOS_DONTADDTORECENT, FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
            FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
        },
    },
    core::{HRESULT, w},
};

struct Apartment;

impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

pub(crate) fn choose(owner: windows_sys::Win32::Foundation::HWND) -> Result<Option<PathBuf>> {
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .context("폴더 선택 창을 초기화할 수 없습니다.")?;
        let _apartment = Apartment;
        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
            .context("폴더 선택 창을 열 수 없습니다.")?;
        dialog
            .SetOptions(
                FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_DONTADDTORECENT,
            )
            .context("폴더 선택 창을 설정할 수 없습니다.")?;
        dialog
            .SetTitle(w!("받을 폴더 선택"))
            .context("폴더 선택 창을 설정할 수 없습니다.")?;
        match dialog.Show(Some(HWND(owner))) {
            Err(error) if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => {
                return Ok(None);
            }
            result => result.context("폴더 선택 창을 열 수 없습니다.")?,
        }
        let item = dialog
            .GetResult()
            .context("선택한 폴더를 가져올 수 없습니다.")?;
        let path = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .context("선택한 폴더의 경로를 가져올 수 없습니다.")?;
        let folder = OsString::from_wide(path.as_wide());
        CoTaskMemFree(Some(path.0.cast()));
        Ok(Some(folder.into()))
    }
}
