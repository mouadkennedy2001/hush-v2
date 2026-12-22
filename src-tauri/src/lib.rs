use std::fs;
use std::path::PathBuf;
use tauri::Manager;

fn cache_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let mut dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?;
    dir.push("cache");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

#[tauri::command]
fn cache_put(app: tauri::AppHandle, key: String, value: String) -> Result<(), String> {
    let safe = key.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect::<String>();
    let mut path = cache_dir(&app)?;
    path.push(format!("{safe}.json"));
    fs::write(path, value).map_err(|e| e.to_string())
}

#[tauri::command]
fn cache_get(app: tauri::AppHandle, key: String) -> Result<Option<String>, String> {
    let safe = key.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect::<String>();
    let mut path = cache_dir(&app)?;
    path.push(format!("{safe}.json"));
    if !path.exists() {
        return Ok(None);
    }
    fs::read_to_string(path).map(Some).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![cache_put, cache_get])
        .run(tauri::generate_context!())
        .expect("error while running VEIL");
}
