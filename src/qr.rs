use crate::Res;
use std::path::Path;
use tauri_plugin_dialog::DialogExt;

fn decode(path: &Path) -> Res<String> {
    if std::fs::metadata(path)
        .map_err(|_| "Файл недоступен")?
        .len()
        > 25 * 1024 * 1024
    {
        return Err("Размер изображения превышает 25 МБ".into());
    }
    let mut reader = image::ImageReader::open(path)
        .and_then(|r| r.with_guessed_format())
        .map_err(|_| "Не удалось открыть изображение")?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(96 * 1024 * 1024);
    reader.limits(limits);
    let gray = reader
        .decode()
        .map_err(|_| "Не удалось прочитать изображение. Максимум 4096 × 4096.")?
        .into_luma8();
    let mut detector = quircs::Quirc::default();
    let mut links = Vec::new();
    for code in detector
        .identify(gray.width() as usize, gray.height() as usize, gray.as_raw())
        .flatten()
    {
        let Ok(data) = code.decode() else { continue };
        let Ok(text) = String::from_utf8(data.payload) else {
            continue;
        };
        let text = text.trim();
        let supported = crate::links::parse(text).is_some()
            || url::Url::parse(text).is_ok_and(|url| url.scheme() == "https");
        if supported && !links.iter().any(|entry| entry == text) {
            links.push(text.to_owned());
        }
    }
    if links.is_empty() {
        return Err(
            "На изображении нет QR с поддерживаемой VPN-ссылкой или HTTPS-подпиской".into(),
        );
    }
    if links.len() > 1 && links.iter().any(|text| text.starts_with("https://")) {
        return Err("Для подписки выберите изображение с одним QR-кодом".into());
    }
    let result = links.join("\n");
    if result.len() > 65536 {
        return Err("Текст из QR слишком длинный".into());
    }
    Ok(result)
}
#[tauri::command]
pub async fn import_qr(app: tauri::AppHandle) -> Res<Option<String>> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        let selected = app
            .dialog()
            .file()
            .add_filter("QR на изображении", &["png", "jpg", "jpeg", "webp", "bmp"])
            .blocking_pick_file();
        match selected {
            Some(file) => decode(&file.into_path().map_err(|_| "Файл недоступен")?).map(Some),
            None => Ok(None),
        }
    })
    .await
    .map_err(|_| "Ошибка чтения QR")?;
    crate::diag::result("importQr", &result);
    result
}
#[test]
fn qr_png_fixture() {
    let Some(path) = std::env::var_os("GORE_TEST_QR") else {
        return;
    };
    let value = decode(Path::new(&path)).unwrap();
    assert!(value.starts_with("vless://") && value.ends_with("#QR-test"));
}
