import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Bot,
  ChevronDown,
  Database,
  HelpCircle,
  Info,
  Sparkles,
  Wifi,
  WifiOff,
  type LucideIcon,
} from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';

import { Logo } from '../../components/brand/Logo';
import { Badge, type BadgeTone } from '../../components/ui/Badge';
import { DataList } from '../../components/ui/DataList';
import { APP_ROUTES } from '../../routes';
import { command, KatiaCommandError } from '../../services/tauri';
import { cn } from '../../utils/cn';

type OfflineMode = 'full' | 'partial' | 'none';

const OFFLINE_BADGE: Record<OfflineMode, { tone: BadgeTone; label: string }> = {
  full: { tone: 'safe', label: 'Funciona sin conexión' },
  partial: { tone: 'warning', label: 'Parcial' },
  none: { tone: 'neutral', label: 'Requiere conexión' },
};

const TOOL_OFFLINE: Record<string, { mode: OfflineMode; note: string }> = {
  'link-inspector': {
    mode: 'full',
    note: 'Reglas locales, historial y lectura de QR. La red solo se usa si marca "Seguir las redirecciones" y el modo sin conexión está desactivado.',
  },
  phishing: {
    mode: 'full',
    note: 'Análisis de mensajes siempre local, con o sin modo sin conexión.',
  },
  'file-safety': {
    mode: 'partial',
    note: 'Análisis estático local. La reputación de archivos requiere conexión.',
  },
  privacy: { mode: 'full', note: 'Inspección local. No requiere claves de API.' },
  exposure: {
    mode: 'partial',
    note: 'DNS y proveedores requieren conexión. Sin conexión solo se muestra caché con su antigüedad.',
  },
  'threat-intel': {
    mode: 'partial',
    note: 'Las listas locales funcionan. Las fuentes remotas requieren conexión; sin conexión se muestra caché con antigüedad.',
  },
  malware: {
    mode: 'full',
    note: 'Sin peticiones de red. La reputación de hashes no está configurada.',
  },
  'web-audit': {
    mode: 'none',
    note: 'Cada auditoría realiza peticiones de red. Con el modo sin conexión se bloquea. La gestión de dominios autorizados sí funciona.',
  },
  vulnerability: {
    mode: 'partial',
    note: 'Consulta OSV.dev con conexión. Sin conexión usa solo la caché local.',
  },
  incidents: {
    mode: 'full',
    note: 'Gestión de casos, evidencias, línea temporal, relaciones e informes sin red ni IA.',
  },
};

const FEATURE_SLUGS = [
  'link-inspector',
  'phishing',
  'file-safety',
  'privacy',
  'exposure',
  'threat-intel',
  'malware',
  'web-audit',
  'vulnerability',
  'incidents',
  'ai-assistant',
  'agents',
  'history',
];

const FEATURE_DESCRIPTIONS: Record<string, string> = {
  'link-inspector':
    'Analiza URLs y códigos QR con reglas deterministas, guarda historial y explica cada señal.',
  phishing:
    'Revisa mensajes, correos EML y cabeceras en busca de suplantación, enlaces engañosos y fraude.',
  'file-safety':
    'Inspección estática sin ejecutar: formato real, hashes, PE/ELF/Mach-O, contenedores y anomalías.',
  privacy:
    'Lee metadatos EXIF, XMP, IPTC y de oficina, y crea copias limpias de imágenes JPEG y PNG.',
  exposure:
    'Comprueba filtraciones y DNS (SPF, DMARC, MX) con proveedores opcionales y verificación de dominio.',
  'threat-intel':
    'Clasifica IPv4, IPv6, dominios, URLs y hashes, y consulta listas locales o fuentes opcionales.',
  malware:
    'Laboratorio estático con YARA, comparación de muestras, relaciones e indicadores. Nunca ejecuta nada.',
  'web-audit':
    'Revisión pasiva de la raíz de dominios autorizados y de sus redirecciones al mismo host.',
  vulnerability:
    'Consulta OSV.dev para vulnerabilidades y coincidencias de versión, con caché local disponible.',
  incidents:
    'Casos, evidencias con hash, línea temporal, relaciones e informes para documentar incidentes.',
  'ai-assistant':
    'Interpreta y explica resultados técnicos. Requiere un proveedor y nunca sustituye una detección.',
  agents:
    'Agentes con permisos acotados y herramientas tipadas. Solo leen por defecto y todo pasa por Rust.',
  history: 'Historial local de análisis guardados para volver a consultarlos sin conexión ni IA.',
};

const INTELLIGENCE_FEATURES: { label: string; mode: OfflineMode; note: string }[] = [
  {
    label: 'Asistente IA',
    mode: 'partial',
    note: 'Requiere un proveedor de IA. Con el modo sin conexión solo funcionan proveedores locales (Ollama en localhost).',
  },
  {
    label: 'Agentes',
    mode: 'partial',
    note: 'Requieren un proveedor de IA. Con el modo sin conexión solo funcionan proveedores locales.',
  },
  {
    label: 'Historial de investigaciones',
    mode: 'full',
    note: 'Historial local de análisis guardados. No requiere conexión ni IA.',
  },
];

const LIMITATIONS: string[] = [
  'Un resultado "Sin detecciones conocidas" no significa que algo sea seguro: solo indica que ninguna fuente o heurística lo marcó.',
  'Las señales heurísticas no están confirmadas. Las interpretaciones de IA nunca se presentan como detecciones verificadas.',
  'Auditoría web: revisión pasiva solo de la raíz del sitio y de sus redirecciones al mismo host. No rastrea el sitio ni prueba formularios, rutas o autenticación. No comprueba revocación (OCSP/CRL) ni DNSSEC.',
  'Vulnerabilidades: la coincidencia de versión la realiza OSV.dev; KATIA no reevalúa rangos de versión.',
  'Exposición digital: el DNS revisa solo SPF, DMARC y MX. La cobertura de filtraciones depende de lo que conozca el proveedor configurado.',
  'Inteligencia de amenazas: URLhaus no publica límites de uso en la documentación consultada. Las direcciones IPv6 y los indicadores SHA-1 no se consultan en URLhaus.',
  'Redacción para proveedores de IA: es un filtro por patrones. No detecta nombres, direcciones postales ni datos personales en texto libre.',
];

const RECOMMENDATIONS: { title: string; items: string[] }[] = [
  {
    title: 'Antes de hacer clic o abrir algo',
    items: [
      'Desconfía de la urgencia, los premios y los avisos que piden actuar ya.',
      'No abras enlaces sospechosos: escribe la web oficial tú mismo en el navegador.',
      'No abras adjuntos que no esperabas, aunque parezcan de alguien conocido.',
    ],
  },
  {
    title: 'Cuentas y datos personales',
    items: [
      'No compartas contraseñas, códigos ni datos bancarios por mensaje o llamada.',
      'Activa la verificación en dos pasos en tus cuentas importantes.',
      'Si sospechas de una filtración, cambia la contraseña y revisa accesos recientes.',
    ],
  },
  {
    title: 'Archivos y descargas',
    items: [
      'Descarga programas solo desde fuentes oficiales.',
      'Si un archivo te sorprende o pide permisos raros, no lo ejecutes.',
      'Antes de compartir una foto o documento, revisa y limpia sus metadatos.',
    ],
  },
  {
    title: 'Cómo interpretar KATIA',
    items: [
      '“Sin detecciones conocidas” no significa seguro: solo que no se encontró una señal conocida.',
      'Las señales heurísticas son avisos orientativos, no pruebas definitivas.',
      'Cuando tengas dudas, confirma por un canal oficial independiente.',
    ],
  },
];

function AboutSection({
  icon: Icon,
  title,
  description,
  children,
  id,
  collapsible = false,
  defaultOpen = true,
}: {
  icon: LucideIcon;
  title: string;
  description?: string;
  children: ReactNode;
  id?: string;
  collapsible?: boolean;
  defaultOpen?: boolean;
}) {
  const contentId = useId();
  const [open, setOpen] = useState(defaultOpen);
  const icon = (
    <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-electric/15">
      <Icon size={15} className="text-electric-soft" aria-hidden="true" />
    </span>
  );

  if (!collapsible) {
    return (
      <section id={id} className="scroll-mt-6">
        <h2 className="flex items-center gap-2 text-section font-semibold tracking-tight text-ink">
          {icon}
          {title}
        </h2>
        {description && (
          <p className="mb-3 mt-2 max-w-3xl pl-9 text-xs text-muted">{description}</p>
        )}
        <div className="mt-3 space-y-3 pl-9 text-sm leading-relaxed text-ink-soft">{children}</div>
      </section>
    );
  }

  return (
    <section id={id} className="scroll-mt-6">
      <h2>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={contentId}
          onClick={() => setOpen((value) => !value)}
          className="flex w-full items-center gap-2 text-left"
        >
          {icon}
          <span className="flex-1 text-section font-semibold tracking-tight text-ink">{title}</span>
          <ChevronDown
            size={16}
            aria-hidden="true"
            className={cn('shrink-0 text-muted transition-transform', open && 'rotate-180')}
          />
        </button>
      </h2>
      {description && <p className="mb-3 mt-2 max-w-3xl pl-9 text-xs text-muted">{description}</p>}
      {open && (
        <div id={contentId} className="mt-3 space-y-3 pl-9 text-sm leading-relaxed text-ink-soft">
          {children}
        </div>
      )}
    </section>
  );
}

function Faq({ question, children }: { question: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-line bg-panel">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="flex w-full items-center gap-2 px-3 py-2.5 text-left text-sm font-medium text-ink"
      >
        <HelpCircle size={15} aria-hidden="true" className="shrink-0 text-muted" />
        <span className="flex-1">{question}</span>
        <ChevronDown
          size={15}
          aria-hidden="true"
          className={cn('shrink-0 text-muted transition-transform', open && 'rotate-180')}
        />
      </button>
      {open && (
        <div className="border-t border-line px-3 py-2.5 text-sm leading-relaxed text-ink-soft">
          {children}
        </div>
      )}
    </div>
  );
}

function Feature({
  icon: Icon,
  title,
  description,
  to,
}: {
  icon: LucideIcon;
  title: string;
  description: string;
  to: string;
}) {
  return (
    <Link
      to={to}
      className="block rounded-xl border border-line bg-panel p-3 transition-colors hover:border-line-strong hover:bg-panel-raised/60"
    >
      <p className="flex items-center gap-2 text-sm font-semibold text-ink">
        <Icon size={15} aria-hidden="true" className="shrink-0 text-electric-soft" />
        {title}
      </p>
      <p className="mt-1 text-xs leading-relaxed text-muted">{description}</p>
    </Link>
  );
}

export default function AboutPage() {
  const appInfo = useQuery({
    queryKey: ['app', 'info'],
    queryFn: () => command('get_app_info'),
    staleTime: Infinity,
  });

  const tools = APP_ROUTES.filter(
    (route) => route.section === 'personal' || route.section === 'research',
  );

  const features = FEATURE_SLUGS.map((slug) =>
    APP_ROUTES.find((route) => route.slug === slug),
  ).filter((route): route is (typeof APP_ROUTES)[number] => Boolean(route));

  return (
    <div className="mx-auto flex max-w-[900px] flex-col gap-8">
      <header>
        <div className="flex items-center gap-3">
          <Logo size={48} />
          <div className="min-w-0">
            <h1 className="text-xl font-semibold tracking-tight text-ink">KATIA</h1>
            <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
              <span>Plataforma de seguridad defensiva</span>
              <span aria-hidden="true">·</span>
              <span>
                {appInfo.isPending
                  ? 'versión…'
                  : appInfo.data
                    ? `versión ${appInfo.data.version}`
                    : 'versión desconocida'}
              </span>
              <Badge tone="safe">Local primero</Badge>
              <Badge tone="violet">IA opcional</Badge>
            </p>
          </div>
        </div>
        <p className="mt-3 text-sm leading-relaxed text-ink-soft">
          KATIA reúne herramientas para comprobar la seguridad digital y para investigación técnica.
          Los motores locales y las reglas deterministas hacen el trabajo; la IA solo interpreta y
          explica resultados. Todas las fuentes externas son opcionales.
        </p>
        <div className="mt-3 flex items-start gap-2 rounded-xl border border-electric/20 bg-electric/5 px-4 py-3 text-sm leading-relaxed text-ink-soft">
          <WifiOff size={16} aria-hidden="true" className="mt-0.5 shrink-0 text-electric-soft" />
          <p>
            <b className="text-ink">Todo vive en tu equipo.</b> El historial y la caché se guardan
            en una base SQLite local; las claves de API, en el almacén del sistema. No hay
            servidores propios de KATIA.
          </p>
        </div>
        {appInfo.isError && (
          <p className="mt-2 text-sm text-danger" role="alert">
            {appInfo.error instanceof KatiaCommandError
              ? appInfo.error.message
              : 'No se pudo obtener la información de la aplicación.'}
          </p>
        )}
        {appInfo.data && (
          <p className="mt-2 text-xs text-muted">
            Plataforma {appInfo.data.platform} · {appInfo.data.arch}
          </p>
        )}
      </header>

      <AboutSection icon={Sparkles} title="Qué puedes hacer" id="funciones">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          {features.map((route) => (
            <Feature
              key={route.slug}
              icon={route.icon}
              title={route.label}
              description={FEATURE_DESCRIPTIONS[route.slug] ?? ''}
              to={route.path}
            />
          ))}
        </div>
      </AboutSection>

      <AboutSection
        icon={Wifi}
        title="Modo sin conexión"
        id="sin-conexion"
        description="Qué sigue funcionando cuando no hay red y qué necesita caché o conexión."
      >
        <DataList
          label="Herramientas y uso sin conexión"
          items={tools.map((route) => {
            const offline = TOOL_OFFLINE[route.slug];
            const badge = offline ? OFFLINE_BADGE[offline.mode] : null;
            return {
              id: route.slug,
              title: route.label,
              trailing: badge ? <Badge tone={badge.tone}>{badge.label}</Badge> : undefined,
            };
          })}
        />
        <p className="text-xs text-muted">
          Con el modo sin conexión activado, ninguna herramienta hace peticiones de red. La caché
          disponible se muestra con su antigüedad y lo no consultado queda como no analizado.
        </p>
      </AboutSection>

      <AboutSection
        icon={Bot}
        title="Funciones de inteligencia"
        id="inteligencia"
        description="Asistente, agentes e historial. El resto de KATIA no depende de la IA."
      >
        <DataList
          label="Funciones de inteligencia"
          items={INTELLIGENCE_FEATURES.map((feature) => ({
            id: feature.label,
            title: feature.label,
            subtitle: feature.note,
            trailing: (
              <Badge tone={OFFLINE_BADGE[feature.mode].tone}>
                {OFFLINE_BADGE[feature.mode].label}
              </Badge>
            ),
          }))}
        />
      </AboutSection>

      <AboutSection
        icon={HelpCircle}
        title="Preguntas frecuentes"
        id="faq"
        description="Lo que KATIA hace, lo que no hace y cómo interpretar sus resultados."
      >
        <div className="space-y-2">
          <Faq question="¿KATIA envía mis datos fuera del equipo?">
            Solo cuando usas una fuente externa que hayas configurado, como OSV.dev, URLhaus, Have I
            Been Pwned o un proveedor de IA. En modo sin conexión no se hace ninguna petición de
            red. Las fuentes y la IA son opcionales; el resto funciona de forma local.
          </Faq>
          <Faq question="¿KATIA es un antivirus?">
            No. No analiza en tiempo real, no bloquea ejecuciones ni monitoriza la red. Inspecciona
            elementos bajo demanda y muestra la evidencia y las señales que encuentra.
          </Faq>
          <Faq question="¿Qué significa «Sin detecciones conocidas»?">
            Que ninguna fuente consultada ni ninguna regla local marcó el elemento. No significa que
            sea seguro: puede no estar catalogado, o las fuentes pueden no cubrir ese tipo de
            indicador.
          </Faq>
          <Faq question="¿Funciona sin conexión?">
            Las reglas locales, el historial y la gestión de casos sí. La reputación de archivos, el
            DNS, OSV.dev y los proveedores de filtraciones necesitan conexión; sin ella se usa la
            caché disponible, indicando su antigüedad.
          </Faq>
          <Faq question="¿La IA decide si algo es peligroso?">
            No. La IA solo interpreta y explica resultados ya calculados. Sus respuestas se
            etiquetan como interpretación y nunca cambian el veredicto ni el nivel de riesgo.
          </Faq>
          <Faq question="¿Dónde se guardan el historial y las claves?">
            El historial y la caché viven en una base SQLite en el directorio de datos de la
            aplicación. Las claves de API se guardan en el almacén de secretos del sistema, nunca en
            la base de datos, los registros ni el frontend.
          </Faq>
        </div>
      </AboutSection>

      <AboutSection
        icon={Info}
        title="Recomendaciones generales"
        id="recomendaciones"
        description="Consejos prácticos reunidos aquí para tenerlos a mano en cualquier momento."
      >
        <div className="grid gap-3 md:grid-cols-2">
          {RECOMMENDATIONS.map((block) => (
            <div key={block.title} className="rounded-lg border border-line bg-panel/70 p-3">
              <p className="text-sm font-medium text-ink">{block.title}</p>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-ink-soft">
                {block.items.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </AboutSection>

      <AboutSection
        icon={AlertTriangle}
        title="Limitaciones conocidas"
        id="limitaciones"
        collapsible
        defaultOpen={false}
      >
        <ul className="flex list-disc flex-col gap-2 pl-5">
          {LIMITATIONS.map((limitation) => (
            <li key={limitation}>{limitation}</li>
          ))}
        </ul>
      </AboutSection>

      <AboutSection
        icon={Database}
        title="Fuentes de datos y atribución"
        id="fuentes"
        description="Las fuentes opcionales solo aparecen si están configuradas."
        collapsible
        defaultOpen={false}
      >
        <ul className="flex flex-col gap-4">
          <li>
            <p className="font-medium text-ink">OSV.dev</p>
            <p className="text-xs text-muted">
              Datos de OSV.dev. Cada registro pertenece a su fuente original; consulte sus términos.
              No requiere clave de API.
            </p>
          </li>
          <li>
            <p className="font-medium text-ink">URLhaus (abuse.ch)</p>
            <p className="text-xs text-muted">
              Fuente opcional que requiere clave de API. Se aplican los términos de uso de abuse.ch,
              enlazados desde la documentación de la integración (no resumidos aquí).
            </p>
          </li>
          <li>
            <p className="font-medium text-ink">Have I Been Pwned</p>
            <p className="text-xs text-muted">
              Fuente opcional de exposición digital que requiere clave de API. Según la
              documentación consultada, los datos se citan a HIBP conforme a CC BY 4.0 (citar a
              HIBP).
            </p>
          </li>
        </ul>
      </AboutSection>

      <footer className="flex items-center gap-2 border-t border-line pt-4 pb-2 text-xs text-muted">
        <Info size={14} aria-hidden="true" />
        Sin servidores propios ni telemetría: KATIA trabaja en tu equipo y las fuentes externas son
        opcionales.
      </footer>
    </div>
  );
}
