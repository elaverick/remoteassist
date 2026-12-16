use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use url::Url;
use wry::WebViewBuilder;

const DEFAULT_RECIPIENT_URL: &str = "https://elaverick.github.io/remoteassist/";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("REMOTEASSIST_RECIPIENT_URL")
        .unwrap_or_else(|_| DEFAULT_RECIPIENT_URL.to_owned());
    let initial_url = Url::parse(&url)?;

    if initial_url.scheme() != "https"
        || initial_url.host_str().is_none()
        || !initial_url.username().is_empty()
        || initial_url.password().is_some()
    {
        return Err("recipient URL must be a valid HTTPS URL without credentials".into());
    }
    let allowed_origin = initial_url.origin();

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("RemoteAssist — Share this PC")
        .with_inner_size(LogicalSize::new(520.0, 680.0))
        .with_min_inner_size(LogicalSize::new(420.0, 560.0))
        .build(&event_loop)?;

    let _webview = WebViewBuilder::new()
        .with_url(initial_url.as_str())
        .with_navigation_handler(move |target| is_allowed_navigation(&target, &allowed_origin))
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

fn is_allowed_navigation(target: &str, allowed_origin: &url::Origin) -> bool {
    if target == "about:blank" {
        return true;
    }
    Url::parse(target)
        .map(|candidate| candidate.origin() == *allowed_origin)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::{is_allowed_navigation, Url};

    #[test]
    fn navigation_is_restricted_to_the_configured_https_origin() {
        let origin = Url::parse("https://support.example.test/").unwrap().origin();
        assert!(is_allowed_navigation("https://support.example.test/index.html", &origin));
        assert!(is_allowed_navigation("about:blank", &origin));
        assert!(!is_allowed_navigation("https://support.example.test.attacker.invalid/", &origin));
        assert!(!is_allowed_navigation("http://support.example.test/", &origin));
        assert!(!is_allowed_navigation("javascript:alert(1)", &origin));
    }
}
