extern crate embed_resource;

fn main() {
    #[cfg(windows)]
    {
        // Получаем абсолютный путь к папке с проектом
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        let rc_path = std::path::Path::new(&manifest_dir).join("app.rc");
        
        // Передаем абсолютный путь компилятору
        embed_resource::compile(rc_path, embed_resource::NONE)
            .manifest_required()
            .unwrap();
    }
}