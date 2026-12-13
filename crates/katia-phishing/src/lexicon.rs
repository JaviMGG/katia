//! Keyword lexicon for fraud patterns, Spanish and English.
//!
//! Matching is case-insensitive and accent-insensitive (the text is folded with
//! [`crate::text::fold`], so the keywords here are written without accents). Multi-word
//! keywords match any whitespace between words. Matches are whole words.
//! The lists are deliberately short and heuristic: a hit is a signal, never a verdict.

use std::sync::OnceLock;

use regex::Regex;

/// Fraud pattern families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Urgency,
    Credentials,
    Payment,
    FraudNarrative,
    Threat,
    CallToAction,
}

pub const ALL_CATEGORIES: [Category; 6] = [
    Category::Urgency,
    Category::Credentials,
    Category::Payment,
    Category::FraudNarrative,
    Category::Threat,
    Category::CallToAction,
];

const URGENCY: &[&str] = &[
    "urgente",
    "urgentemente",
    "inmediatamente",
    "de inmediato",
    "ahora mismo",
    "ultimo aviso",
    "aviso final",
    "ultima oportunidad",
    "en 24 horas",
    "24 horas",
    "48 horas",
    "caducara",
    "caduca hoy",
    "expira hoy",
    "tiempo limitado",
    "accion inmediata",
    "actua ya",
    "actue ya",
    "suspendida",
    "suspendido",
    "bloqueada",
    "bloqueado",
    "urgent",
    "immediately",
    "act now",
    "last warning",
    "final notice",
    "final warning",
    "expires today",
    "expires soon",
    "account suspended",
    "account locked",
    "limited time",
    "within 24 hours",
    "right away",
];

const CREDENTIALS: &[&str] = &[
    "contrasena",
    "clave de acceso",
    "clave secreta",
    "credenciales",
    "usuario y contrasena",
    "codigo de verificacion",
    "codigo de seguridad",
    "clave dinamica",
    "clave de un solo uso",
    "codigo otp",
    "datos bancarios",
    "numero de tarjeta",
    "codigo cvv",
    "fecha de caducidad",
    "verifica tu cuenta",
    "verifique su cuenta",
    "confirma tus datos",
    "confirme sus datos",
    "actualiza tus datos",
    "actualice sus datos",
    "inicia sesion",
    "accede a tu cuenta",
    "password",
    "credentials",
    "verification code",
    "one-time code",
    "verify your account",
    "confirm your identity",
    "update your details",
    "sign in",
    "log in",
    "social security number",
    "bank details",
    "card number",
    "security code",
];

const PAYMENT: &[&str] = &[
    "transferencia urgente",
    "bizum",
    "pague",
    "pagar la tasa",
    "tasa de aduanas",
    "gastos de envio",
    "tarifa de envio",
    "pago pendiente",
    "reembolso",
    "tarjeta regalo",
    "tarjetas regalo",
    "tarjetas de regalo",
    "google play",
    "itunes",
    "apple gift",
    "bitcoin",
    "criptomoneda",
    "monedero",
    "western union",
    "moneygram",
    "paysafecard",
    "usdt",
    "wire transfer",
    "gift card",
    "gift cards",
    "pay the fee",
    "pending payment",
    "refund",
];

const FRAUD_NARRATIVE: &[&str] = &[
    "has ganado",
    "ha sido seleccionado",
    "premio",
    "loteria",
    "herencia",
    "te ha tocado",
    "inversion garantizada",
    "ganancias garantizadas",
    "ingresos garantizados",
    "dinero facil",
    "trabajo desde casa",
    "soy tu hijo",
    "soy tu madre",
    "nuevo numero",
    "cambio de numero",
    "no puedo hablar",
    "no llames",
    "es una emergencia",
    "envia dinero",
    "no se lo digas",
    "you have won",
    "you won",
    "winner",
    "lottery",
    "inheritance",
    "guaranteed returns",
    "easy money",
    "work from home",
    "don't tell anyone",
];

const THREAT: &[&str] = &[
    "multa",
    "sancion",
    "embargo",
    "detenido",
    "orden de arresto",
    "demanda",
    "proceso judicial",
    "juzgado",
    "policia",
    "guardia civil",
    "fiscalia",
    "se cerrara",
    "sera cerrada",
    "sera bloqueada",
    "perdera el acceso",
    "legal action",
    "arrest",
    "lawsuit",
    "will be closed",
    "will be blocked",
    "will be deleted",
    "account will be closed",
];

const CALL_TO_ACTION: &[&str] = &[
    "haz clic",
    "haga clic",
    "pulsa aqui",
    "pulse aqui",
    "pulsa el enlace",
    "accede aqui",
    "accede a este enlace",
    "descarga",
    "descargue",
    "abre el adjunto",
    "abra el adjunto",
    "ver documento",
    "ver el documento",
    "click here",
    "click the link",
    "click below",
    "open the attachment",
    "download",
    "follow this link",
    "tap here",
];

impl Category {
    /// Stable indicator kind.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Urgency => "urgencia_artificial",
            Self::Credentials => "solicitud_credenciales",
            Self::Payment => "pago_o_tarjetas_regalo",
            Self::FraudNarrative => "patron_fraude_comun",
            Self::Threat => "amenaza_o_coaccion",
            Self::CallToAction => "llamada_a_la_accion",
        }
    }

    /// Indicator title in Spanish.
    pub fn title(self) -> &'static str {
        match self {
            Self::Urgency => "Urgencia artificial",
            Self::Credentials => "Solicitud de credenciales o datos personales",
            Self::Payment => "Patrón de pago o tarjetas regalo",
            Self::FraudNarrative => "Narrativa típica de estafa",
            Self::Threat => "Amenaza o presión legal",
            Self::CallToAction => "Llamada a abrir enlaces o adjuntos",
        }
    }

    /// Explanation shown with the indicator.
    pub fn detail(self) -> &'static str {
        match self {
            Self::Urgency => {
                "El texto presiona para actuar deprisa, un recurso habitual para que la víctima no piense."
            }
            Self::Credentials => {
                "El texto pide contraseñas, códigos o datos bancarios. Las entidades legítimas no suelen pedirlos por mensaje."
            }
            Self::Payment => {
                "El texto pide pagos, transferencias o tarjetas regalo, un método muy usado en estafas."
            }
            Self::FraudNarrative => {
                "El texto contiene fórmulas habituales de estafas (premios, herencias, emergencias familiares, ingresos garantizados)."
            }
            Self::Threat => {
                "El texto amenaza con sanciones, bloqueos o acciones legales para forzar una reacción."
            }
            Self::CallToAction => {
                "El texto invita a hacer clic, descargar o abrir algo. Es la vía habitual para llevar a un sitio falso o a un archivo malicioso."
            }
        }
    }

    fn words(self) -> &'static [&'static str] {
        match self {
            Self::Urgency => URGENCY,
            Self::Credentials => CREDENTIALS,
            Self::Payment => PAYMENT,
            Self::FraudNarrative => FRAUD_NARRATIVE,
            Self::Threat => THREAT,
            Self::CallToAction => CALL_TO_ACTION,
        }
    }

    fn pattern(self) -> Option<&'static Regex> {
        static CELLS: [OnceLock<Option<Regex>>; 6] = [
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
        ];
        let index = ALL_CATEGORIES.iter().position(|c| *c == self)?;
        CELLS[index]
            .get_or_init(|| {
                let alternatives: Vec<String> = self
                    .words()
                    .iter()
                    .map(|word| {
                        word.split(' ')
                            .map(regex::escape)
                            .collect::<Vec<_>>()
                            .join(r"\s+")
                    })
                    .collect();
                let pattern = format!(r"\b(?:{})\b", alternatives.join("|"));
                Regex::new(&pattern).ok()
            })
            .as_ref()
    }
}

/// One keyword occurrence. Offsets are character indexes into the scanned text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub category: Category,
    pub keyword: String,
    pub start: usize,
    pub end: usize,
}

/// Finds every lexicon hit. `folded` must be [`crate::text::fold`] of the text in `chars`,
/// so that both have the same number of characters.
pub fn scan(folded: &str, chars: &[char]) -> Vec<Hit> {
    // Byte offset -> character offset, built once for the whole text.
    let mut char_at_byte = vec![0usize; folded.len() + 1];
    for (char_index, (byte_index, c)) in folded.char_indices().enumerate() {
        char_at_byte[byte_index..byte_index + c.len_utf8()].fill(char_index);
    }
    char_at_byte[folded.len()] = folded.chars().count();

    let mut hits = Vec::new();
    for category in ALL_CATEGORIES {
        let Some(pattern) = category.pattern() else {
            continue;
        };
        for found in pattern.find_iter(folded) {
            let start = char_at_byte[found.start()];
            let end = char_at_byte[found.end()].min(chars.len());
            let keyword: String = chars[start.min(end)..end].iter().collect();
            hits.push(Hit {
                category,
                keyword,
                start,
                end,
            });
        }
    }
    hits.sort_by_key(|hit| hit.start);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::fold;

    fn scan_text(text: &str) -> Vec<Hit> {
        let folded = fold(text);
        let chars: Vec<char> = text.chars().collect();
        scan(&folded, &chars)
    }

    #[test]
    fn matches_spanish_keywords_without_accents() {
        let hits = scan_text("Tu CONTRASEÑA ha caducado, pulse aquí. URGENTE");
        let categories: Vec<Category> = hits.iter().map(|h| h.category).collect();
        assert!(categories.contains(&Category::Credentials));
        assert!(categories.contains(&Category::Urgency));
        assert!(
            hits.iter()
                .any(|h| h.keyword.to_lowercase().contains("contrase"))
        );
    }

    #[test]
    fn matches_english_keywords_and_multiword_spacing() {
        let hits = scan_text("Please verify\n   your account now. Click here.");
        assert!(hits.iter().any(|h| h.category == Category::Credentials));
        assert!(hits.iter().any(|h| h.category == Category::CallToAction));
    }

    #[test]
    fn whole_word_only() {
        // "premiso" must not match "premio".
        assert!(scan_text("Tienes un premiso pendiente").is_empty());
    }

    #[test]
    fn offsets_are_character_offsets() {
        let text = "ñññ urgente";
        let hits = scan_text(text);
        let hit = hits.first().expect("one hit");
        let chars: Vec<char> = text.chars().collect();
        let slice: String = chars[hit.start..hit.end].iter().collect();
        assert_eq!(slice, "urgente");
    }
}
