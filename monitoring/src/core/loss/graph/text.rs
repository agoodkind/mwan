use super::Canvas;
use ab_glyph::Font;
use ab_glyph::FontRef;
use ab_glyph::ScaleFont;
use ab_glyph::point;
use anyhow::Result;

// Liberation Mono Regular at 384 dpi (4x scale for the 2000 px canvas).
// This subset retains Latin-1 and the ellipsis from go-fonts/liberation v0.6.0 under LICENSE-SIL.
pub(super) struct Text {
    face: FontRef<'static>,
    scale: f32,
    advance: f32,
}

impl Text {
    pub(super) fn new(points: f32) -> Result<Self> {
        let face = FontRef::try_from_slice(include_bytes!("mono.ttf"))?;
        let scale = face
            .pt_to_px_scale(points * 4.0)
            .ok_or_else(|| anyhow::anyhow!("missing font units"))?
            .y;
        let advance = face.as_scaled(scale).h_advance(face.glyph_id('0'));
        Ok(Self {
            face,
            scale,
            advance,
        })
    }

    pub(super) fn width(&self, text: &str) -> usize {
        (text.chars().count() as f32 * self.advance).ceil() as usize
    }

    pub(super) fn fit(&self, text: &str, width: usize) -> String {
        let count = (width as f32 / self.advance).floor() as usize;
        if text.chars().count() <= count {
            return text.to_owned();
        }
        let mut short: String = text.chars().take(count.saturating_sub(1)).collect();
        short.push('…');
        short
    }

    pub(super) fn draw(&self, canvas: &mut Canvas, x: usize, center: usize, text: &str) {
        let font = self.face.as_scaled(self.scale);
        let baseline = center as f32 + (font.ascent() + font.descent()) / 2.0;
        for (index, ch) in text.chars().enumerate() {
            let mut glyph = font.scaled_glyph(ch);
            glyph.position = point(x as f32 + index as f32 * self.advance, baseline);
            if let Some(outline) = font.outline_glyph(glyph) {
                let origin = outline.px_bounds().min;
                outline.draw(|dx, dy, coverage| {
                    if coverage > 0.0 {
                        let px = origin.x as i32 + dx as i32;
                        let py = origin.y as i32 + dy as i32;
                        if px >= 0 && py >= 0 {
                            let color = 11 + (coverage.min(1.0) * 63.0).round() as u8;
                            canvas.pixel(px as usize, py as usize, color);
                        }
                    }
                });
            }
        }
    }

    pub(super) fn centered(&self, canvas: &mut Canvas, center: usize, y: usize, text: &str) {
        let width = self.width(text);
        let x = center
            .saturating_sub(width / 2)
            .min(canvas.width.saturating_sub(width));
        self.draw(canvas, x, y, text);
    }
}
