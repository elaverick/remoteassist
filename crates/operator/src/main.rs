use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wry::WebViewBuilder;

const DEFAULT_OPERATOR_URL: &str =
    "https://elaverick.github.io/remoteassist/operator.html";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("REMOTEASSIST_OPERATOR_URL")
        .unwrap_or_else(|_| DEFAULT_OPERATOR_URL.to_owned());

    if !url.starts_with("https://") {
        return Err("operator console URL must use HTTPS".into());
    }

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("RemoteAssist — IT Professional")
        .with_inner_size(LogicalSize::new(1440.0, 900.0))
        .with_min_inner_size(LogicalSize::new(900.0, 600.0))
        .build(&event_loop)?;

    let allowed_origin = url.split('/').take(3).collect::<Vec<_>>().join("/");
    let _webview = WebViewBuilder::new()
        .with_url(&url)
        .with_navigation_handler(move |target| {
            target.starts_with(&allowed_origin) || target == "about:blank"
        })
        .build(&window)?;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            *control_flow = ControlFlow::Exit;
        }
    });
}
