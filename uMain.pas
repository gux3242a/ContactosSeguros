unit uMain;

{ Contactos de Gmail con datos protegidos (AES-128) y login con llave privada
  Windows y Android (FireMonkey).

  - Login con usuario y contraseña (y huella en Android). En el código NO
    están ni la contraseña ni la llave privada: solo la huella PBKDF2 del
    usuario+contraseña y la llave AES "envuelta" (cifrada) con ellos.
    Tras 3 intentos fallidos la app se bloquea 30 segundos.
  - La llave AES de 128 bits (derivada de la llave privada A...) se
    desenvuelve al entrar y solo vive en memoria mientras la sesión está abierta.
  - Después del login de la app se inicia sesión con Google (correo y
    contraseña en la página oficial de Google) y se cargan los contactos.
  - Las notas con ** escritas en Gmail se encriptan solas en Gmail al cargar.
  - La llave privada se puede cambiar desde Cuenta: se re-encripta todo y la
    llave nueva se guarda (envuelta) en un contacto de configuración, así
    Windows y Android usan la misma.
  - En las notas, lo que va después de ** se protege:
        user **[juan]      pasw **Abc123.
    Al cargar se ve ENCRIPTADO; el botón "Mostrar datos" lo descifra. }

interface

uses
  System.SysUtils, System.Types, System.UITypes, System.Classes, System.Variants,
  System.Threading, System.JSON, System.Net.HttpClient, System.Net.URLClient,
  System.NetEncoding, System.DateUtils, System.Math, System.IOUtils, System.TypInfo,
  FMX.Types, FMX.Controls, FMX.Forms, FMX.Graphics, FMX.Dialogs, FMX.StdCtrls,
  FMX.Controls.Presentation, FMX.ListBox, FMX.Edit, FMX.Objects, FMX.Layouts,
  FMX.Memo, FMX.Memo.Types, FMX.ScrollBox,
  {$IFDEF ANDROID} FMX.BiometricAuth, {$ENDIF} FMX.Platform,
  uAES128, uSeguridad, uGoogleAuth;

const
  // ===== CONFIGURACIÓN DE GOOGLE (ver LEEME.txt) =====
  // ID de cliente de OAuth de tipo "App de escritorio" (Google Cloud)
  GOOGLE_CLIENT_ID     = 'PEGA_AQUI_TU_CLIENT_ID';
  GOOGLE_CLIENT_SECRET = 'PEGA_AQUI_TU_CLIENT_SECRET';
  GOOGLE_SCOPES = 'openid email profile https://www.googleapis.com/auth/contacts';
  // Tu correo de Gmail: Google irá directo a esta cuenta y solo pedirá la contraseña
  GOOGLE_CORREO = '';   // opcional: tu correo de Gmail

  // Contacto donde se guarda la llave AES envuelta (para Windows y Android)
  CONFIG_NOMBRE  = 'Contactos Seguros - configuracion (no borrar)';
  CONFIG_PREFIJO = 'CSCFG1:';     // llave AES envuelta
  CONFIG_PWD     = 'CSPWD1:';     // contraseña nueva de la app (si se recuperó)
  CONFIG_REC     = 'CSREC1:';     // código de recuperación (protegido)

  // ===== LOGIN (no se guardan ni la contraseña ni la llave privada) =====
  // HUELLA_USUARIO = PBKDF2-HMAC-SHA256(minúsculas(usuario) + #0 + contraseña)
  // CLAVE_ENVUELTA = llave AES-128 (derivada de la llave privada) cifrada con
  //                  una llave que sale del usuario + contraseña.
  // Para cambiar usuario o contraseña: ver LEEME.txt.
  HUELLA_USUARIO = 'PEGA_AQUI_TU_HUELLA_USUARIO';
  CLAVE_ENVUELTA = 'PEGA_AQUI_TU_CLAVE_ENVUELTA';
  SAL_LOGIN      = 'ContactosGmail|usuario|v1';
  SAL_KEK        = 'ContactosGmail|kek|v1';
  ITERACIONES    = 10000;
  ARCHIVO_HUELLA = 'acceso_huella.dat';   // solo Android
  ARCHIVO_ACCESO = 'acceso.dat';          // contraseña nueva (después de recuperarla)
  ARCHIVO_RECUPERA = 'recuperacion.dat';  // código de recuperación (solo su huella)
  ARCHIVO_CORREO = 'correo_google.txt';   // último correo de Google usado
  ARCHIVO_TOKEN  = 'token_google.dat';    // sesión de Google guardada (cifrada)
  SAL_REC        = 'ContactosGmail|recupera|v1';
  SAL_AES        = 'ContactosGmail|aes|v1';
  // Para qué se pidió la llave privada
  PEDIR_MOSTRAR = 1;
  PEDIR_EDITAR  = 2;
  PEDIR_GUARDAR = 3;
  SAL_REC_KEK    = 'ContactosGmail|recupera-kek|v1';
  LETRAS_CODIGO  = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

  MAX_INTENTOS     = 3;
  SEGUNDOS_BLOQUEO = 30;

  COLOR_PRIMARIO  = $FF1F3B63;
  COLOR_FONDO     = $FF0E0E10;   // fondo oscuro, como la app de Contactos
  COLOR_SUPERFICIE= $FF1C1C1F;
  COLOR_TEXTO     = $FFF2F2F2;
  COLOR_TEXTO2    = $FF9A9AA2;
  COLOR_PROTEGIDO = $FF8E6CFF;   // morado: contacto con datos protegidos
  RUTA_CANDADO =
    'M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 0.9-2 2v10c0 1.1 0.9 2 2 2h12' +
    'c1.1 0 2-0.9 2-2V10c0-1.1-0.9-2-2-2zm-6 9c-1.1 0-2-0.9-2-2s0.9-2 2-2 2 0.9 2 2-0.9 2-2 2z' +
    'm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z';
  COLOR_AZUL      = $FF5B9BFF;
  COLOR_HEADER    = $FF173A7A;
  ICONO_PERSONAS =
    'M16 11c1.66 0 2.99-1.34 2.99-3S17.66 5 16 5c-1.66 0-3 1.34-3 3s1.34 3 3 3zm-8 0' +
    'c1.66 0 2.99-1.34 2.99-3S9.66 5 8 5C6.34 5 5 6.34 5 8s1.34 3 3 3zm0 2c-2.33 0-7 1.17-7 3.5V19h14' +
    'v-2.5c0-2.33-4.67-3.5-7-3.5zm8 0c-0.29 0-0.62 0.02-0.97 0.05 1.16 0.84 1.97 1.97 1.97 3.45V19h6' +
    'v-2.5c0-2.33-4.67-3.5-7-3.5z';
  ICONO_AGREGAR =
    'M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm5 11h-4v4h-2v-4H7v-2h4V7h2v4h4v2z';
  ICONO_PERSONA =
    'M12 12c2.21 0 4-1.79 4-4s-1.79-4-4-4-4 1.79-4 4 1.79 4 4 4zm0 2c-2.67 0-8 1.34-8 4v2h16v-2' +
    'c0-2.66-5.33-4-8-4z';
  COLORES_AVATAR: array[0..5] of TAlphaColor =
    ($FFF2A541, $FF3D7EEA, $FF5CBF5A, $FFB4D445, $FFE05A8A, $FF2BB3A3);

type
  TEtiqueta = record
    Nombre: string;
    Recurso: string;
  end;

  TContacto = record
    Nombre, Telefono, Correo: string;
    Nombres, Apellidos: string;   // para editar
    Nota: string;
    Etiquetas: TArray<string>;
    Recurso, Etag: string;      // people/c... y versión (para actualizar)
  end;

  TInfoNota = record
    HuboPlanos: Boolean;        // había datos ** sin cifrar
    HuboFallos: Boolean;        // algún dato no se pudo descifrar
  end;

  TNuevoContacto = record
    Nombre, Apellido, Telefono, Correo, Nota, Etiqueta: string;
  end;

  TfrmMain = class(TForm)
    // ---------- Login ----------
    layLogin: TLayout;
    recFondoLogin: TRectangle;
    recTarjetaLogin: TRectangle;
    pthCandado: TPath;
    lblTituloLogin: TLabel;
    lblSubLogin: TLabel;
    edtUsuario: TEdit;
    edtLlave: TEdit;
    PasswordEditButton1: TPasswordEditButton;
    btnEntrar: TButton;
    btnHuella: TButton;
    lblErrorLogin: TLabel;
    // ---------- Inicio de sesión con Google ----------
    layGoogle: TLayout;
    recFondoGoogle: TRectangle;
    recTarjetaGoogle: TRectangle;
    cirGoogle: TCircle;
    lblGoogleLogo: TLabel;
    lblGoogleTit: TLabel;
    lblGoogleSub: TLabel;
    btnGoogle: TButton;
    lblGoogleEstado: TLabel;
    btnGoogleSalir: TButton;
    // ---------- App: "Mis contactos" ----------
    layApp: TLayout;
    recHeader: TRectangle;
    layHeaderTop: TLayout;
    lblHola: TLabel;
    btnCargar: TButton;
    lblTituloApp: TLabel;
    recBuscar: TRectangle;
    edtBuscar: TEdit;
    hsbChips: THorzScrollBox;
    lblEstado: TLabel;
    vsbContactos: TVertScrollBox;
    // Cuenta
    layCuenta: TLayout;
    recCuenta: TRectangle;
    cirCuenta: TCircle;
    lblCuentaIni: TLabel;
    lblCuentaNombre: TLabel;
    lblCuentaInfo: TLabel;
    btnActualizarCuenta: TButton;
    btnCambiarLlave: TButton;
    btnSalir: TButton;
    // Barra inferior
    recNav: TRectangle;
    layNavContactos: TLayout;
    pthNavContactos: TPath;
    lblNavContactos: TLabel;
    layNavProtegidos: TLayout;
    pthNavProtegidos: TPath;
    lblNavProtegidos: TLabel;
    layNavNuevo: TLayout;
    pthNavNuevo: TPath;
    lblNavNuevo: TLabel;
    layNavCuenta: TLayout;
    pthNavCuenta: TPath;
    lblNavCuenta: TLabel;
    // ---------- Detalle de contacto ----------
    layDetalle: TLayout;
    layTopDet: TLayout;
    btnVolver: TButton;
    vsbDetalle: TVertScrollBox;
    layAvatarDet: TLayout;
    cirAvatarDet: TCircle;
    lblInicialDet: TLabel;
    pthCandadoDet: TPath;
    lblNombreDet: TLabel;
    lblEstadoDet: TLabel;
    recInfoDet: TRectangle;
    lblInfoDet: TLabel;
    recNotasDet: TRectangle;
    lblNotasTit: TLabel;
    lblNotasDet: TLabel;
    btnMostrarDet: TButton;
    // ---------- Nuevo contacto ----------
    layNuevo: TLayout;
    recEncNuevo: TRectangle;
    lblTituloNuevo: TLabel;
    vsbNuevo: TVertScrollBox;
    edtNombre: TEdit;
    edtApellido: TEdit;
    edtTelefono: TEdit;
    edtCorreo: TEdit;
    lblEtiquetaNuevo: TLabel;
    cmbEtiquetaNuevo: TComboBox;
    lblNotaNuevo: TLabel;
    memNota: TMemo;
    chkCifrar: TCheckBox;
    btnGuardar: TButton;
    btnCancelar: TButton;
    // ---------- Cambiar llave privada ----------
    layLlave: TLayout;
    recEncLlave: TRectangle;
    lblTituloLlave: TLabel;
    vsbLlave: TVertScrollBox;
    lblLlaveInfo: TLabel;
    edtLlaveNueva: TEdit;
    PasswordEditButton2: TPasswordEditButton;
    edtLlaveConfirma: TEdit;
    edtPassApp: TEdit;
    btnAplicarLlave: TButton;
    btnCancelarLlave: TButton;
    lblLlaveEstado: TLabel;
    // ---------- No visuales ----------
    // ---------- Recuperar contraseña ----------
    btnOlvide: TButton;
    btnNuevoCodigo: TButton;
    layRecuperar: TLayout;
    recEncRec: TRectangle;
    lblTituloRec: TLabel;
    vsbRec: TVertScrollBox;
    lblRecInfo: TLabel;
    edtUsuarioRec: TEdit;
    edtCodigoRec: TEdit;
    edtPassNueva: TEdit;
    PasswordEditButton3: TPasswordEditButton;
    edtPassConfirma: TEdit;
    btnRecuperar: TButton;
    btnCancelarRec: TButton;
    lblRecEstado: TLabel;
    // ---------- Salir, editar y pedir llave privada ----------
    btnSalirHeader: TButton;
    btnEditarDet: TButton;
    recPedir: TRectangle;
    recPedirCard: TRectangle;
    lblPedirTit: TLabel;
    lblPedirSub: TLabel;
    edtPedirLlave: TEdit;
    PasswordEditButton4: TPasswordEditButton;
    lblPedirError: TLabel;
    btnPedirOK: TButton;
    btnPedirHuella: TButton;
    btnPedirCancelar: TButton;
    chkVerPass: TCheckBox;
    chkVerLlave: TCheckBox;
    tmrBloqueo: TTimer;
    procedure FormCreate(Sender: TObject);
    procedure btnEntrarClick(Sender: TObject);
    procedure btnHuellaClick(Sender: TObject);
    procedure btnGoogleClick(Sender: TObject);
    procedure btnCambiarLlaveClick(Sender: TObject);
    procedure btnOlvideClick(Sender: TObject);
    procedure chkVerPassChange(Sender: TObject);
    procedure chkVerLlaveChange(Sender: TObject);
    procedure btnEditarDetClick(Sender: TObject);
    procedure btnPedirOKClick(Sender: TObject);
    procedure btnPedirCancelarClick(Sender: TObject);
    procedure btnPedirHuellaClick(Sender: TObject);
    procedure edtPedirLlaveKeyDown(Sender: TObject; var Key: Word; var KeyChar: Char; Shift: TShiftState);
    procedure btnRecuperarClick(Sender: TObject);
    procedure btnCancelarRecClick(Sender: TObject);
    procedure btnNuevoCodigoClick(Sender: TObject);
    procedure btnAplicarLlaveClick(Sender: TObject);
    procedure btnCancelarLlaveClick(Sender: TObject);
    procedure edtLlaveKeyDown(Sender: TObject; var Key: Word; var KeyChar: Char;
      Shift: TShiftState);
    procedure tmrBloqueoTimer(Sender: TObject);
    procedure btnSalirClick(Sender: TObject);
    procedure btnCargarClick(Sender: TObject);
    procedure edtBuscarChangeTracking(Sender: TObject);
    procedure NavClick(Sender: TObject);
    procedure FormResize(Sender: TObject);
    procedure btnVolverClick(Sender: TObject);
    procedure btnMostrarDetClick(Sender: TObject);
    procedure FormKeyUp(Sender: TObject; var Key: Word; var KeyChar: Char;
      Shift: TShiftState);
    procedure btnNuevoClick(Sender: TObject);
    procedure btnGuardarClick(Sender: TObject);
    procedure btnCancelarClick(Sender: TObject);
  private
    FEtiquetas: TArray<TEtiqueta>;
    FContactos: TArray<TContacto>;
    FMostrarCifrado: Boolean;
    FClaveAES: TBytes;          // solo en memoria mientras la sesión está abierta
    FIntentos: Integer;
    FBloqueadoHasta: TDateTime;
    FLogin: TGoogleLogin;
    FAccessToken, FRefreshToken: string;
    FTokenExpira: TDateTime;
    FGoogleEmail, FGoogleNombre: string;
    FKEK: TBytes;                       // llave que sale del usuario+contraseña de la app
    FConfigRecurso, FConfigEtag, FConfigNota: string;
    FAutoCifradas: Integer;
    FActual: Integer;                 // contacto abierto en el detalle
    FOrden: Integer;                  // para ordenar filas en la lista
    FEtiquetaSel: Integer;            // -1 = todas; 0.. = índice en FEtiquetas
    FPestana: Integer;                // 0 Contactos, 1 Protegidos, 3 Cuenta
    FUsuario: string;                 // nombre para el saludo
    FCodigoNuevo: string;             // código de recuperación recién creado
    FEditando: Integer;               // -1 = contacto nuevo; si no, índice que se edita
    FPedirAccion: Integer;            // PEDIR_MOSTRAR / PEDIR_EDITAR / PEDIR_GUARDAR
    FLlaveVerificada: Boolean;        // ya se escribió la llave en esta edición
    FHuellaParaLlave: Boolean;        // la huella se usa para la llave, no para el login
    FIntentosLlave: Integer;
    FAppActiva: Boolean;              // la app está al frente (Android)
    FCodigoPendiente: string;         // código de Google que llegó con la app en segundo plano
    {$IFDEF ANDROID}
    FBiometria: TBiometricAuth;
    {$ENDIF}
    procedure MostrarGoogle;
    procedure AlRecibirCodigo(const Codigo, Error: string);
    function ActualizarNota(Http: THTTPClient; Indice: Integer; const Nueva: string): Boolean;
    function Envolver(const Clave, KEK: TBytes): string;
    procedure GuardarConfig(Http: THTTPClient; const Nota: string);
    function RutaArchivo(const Nombre: string): string;
    procedure PedirLlave(Accion: Integer);
    procedure EntrarConGoogleGuardado;
    procedure GuardarTokenGoogle;
    function AppEvento(AAppEvent: TApplicationEvent; AContext: TObject): Boolean;
    procedure LlaveAceptada;
    function LlaveCorrecta(const Texto: string): Boolean;
    procedure AbrirEditar;
    function ActualizarContactoEnGoogle(const Recurso: string; const N: TNuevoContacto): string;
    function CorreoGoogle: string;
    function LeerArchivo(const Nombre: string): string;
    procedure EscribirArchivo(const Nombre, Texto: string);
    function ComprobarPassword(const Usuario, Pass: string; out KEK: TBytes): Boolean;
    function LineaConfig(const Prefijo: string): string;
    function ArmarConfig(const Envuelta, Pwd, Rec: string): string;
    function CrearRecuperacion(out Codigo: string): string;
    procedure SincronizarSeguridad(Http: THTTPClient);
    function DesenvolverClave(const KEK: TBytes; const Envuelta: string = ''): TBytes;
    function RutaHuella: string;
    procedure MostrarPantalla(Login: Boolean);
    function ObtenerToken(Http: THTTPClient): string;
    procedure DescargarDeGoogle;
    function CrearContactoEnGoogle(const N: TNuevoContacto): string;
    function NotaParaGuardar(const Nota: string): string;
    procedure MostrarContactos;
    procedure LimpiarLista;
    procedure ConstruirChips;
    procedure ChipClick(Sender: TObject);
    procedure PintarChips;
    procedure AgregarFila(Indice: Integer);
    procedure FilaClick(Sender: TObject);
    procedure SeleccionarPestana(Pestana: Integer);
    procedure MostrarCuenta;
    procedure AbrirDetalle(Indice: Integer);
    procedure MostrarDetalle;
    function CrearCandado(AOwner: TFmxObject; Tam: Single; Color: TAlphaColor): TPath;
    function TieneEtiqueta(const C: TContacto; const Recurso: string): Boolean;
    function EsEtiquetaDeUsuario(const Recurso: string): Boolean;
    function ProcesarNota(const Nota: string; Cifrar: Boolean; const Clave: TBytes; var Info: TInfoNota): string;
    function ProcesarDato(const Dato: string; Cifrar: Boolean; const Clave: TBytes; var Info: TInfoNota): string;
    {$IFDEF ANDROID}
    procedure BiometriaOK(Sender: TObject);
    procedure BiometriaFallo(Sender: TObject; const FailReason: TBiometricFailReason; const ResultMessage: string);
    {$ENDIF}
  public
    destructor Destroy; override;
  end;

var
  frmMain: TfrmMain;

implementation

{$R *.fmx}

{ ======================= Utilidades ======================= }

// Cliente HTTP con tiempo límite: si la red no responde, sale un error
// en lugar de quedarse esperando para siempre
function NuevoHttp: THTTPClient;
begin
  Result := THTTPClient.Create;
  Result.ConnectionTimeout := 15000;   // 15 s para conectar
  Result.ResponseTimeout := 30000;     // 30 s para responder
end;

function JS(V: TJSONValue; const Path: string): string;
var
  X: TJSONValue;
begin
  Result := '';
  if V = nil then Exit;
  X := V.FindValue(Path);
  if X <> nil then
    Result := X.Value;
end;

function HexABytes(const Hex: string): TBytes;
var
  i: Integer;
begin
  SetLength(Result, Length(Hex) div 2);
  for i := 0 to High(Result) do
    Result[i] := StrToInt('$' + Copy(Hex, i * 2 + 1, 2));
end;

function Base64SinSaltos: TBase64Encoding;
begin
  Result := TBase64Encoding.Create(0);   // 0 = sin saltos de línea
end;

// AES-128 CBC; devuelve Base64(IV + datos cifrados)
function CifrarTexto(const Texto: string; const Clave: TBytes): string;
var
  IV, Todo: TBytes;
  i: Integer;
  B64: TBase64Encoding;
begin
  SetLength(IV, 16);
  for i := 0 to 15 do
    IV[i] := Random(256);
  Todo := IV + AESEncryptCBC(TEncoding.UTF8.GetBytes(Texto), Clave, IV);
  B64 := Base64SinSaltos;
  try
    Result := B64.EncodeBytesToString(Todo);
  finally
    B64.Free;
  end;
end;

function DescifrarTexto(const Cifrado: string; const Clave: TBytes): string;
var
  Todo: TBytes;
  B64: TBase64Encoding;
begin
  B64 := Base64SinSaltos;
  try
    Todo := B64.DecodeStringToBytes(Cifrado);
  finally
    B64.Free;
  end;
  if (Length(Todo) < 32) or ((Length(Todo) mod 16) <> 0) then
    raise Exception.Create('No es un dato cifrado');
  Result := TEncoding.UTF8.GetString(
    AESDecryptCBC(Copy(Todo, 16, Length(Todo) - 16), Clave, Copy(Todo, 0, 16)));
end;

function PareceCifrado(const Dato: string): Boolean;
var
  ch: Char;
begin
  Result := (Length(Dato) >= 44) and ((Length(Dato) mod 4) = 0);
  if Result then
    for ch in Dato do
      if not CharInSet(ch, ['A'..'Z', 'a'..'z', '0'..'9', '+', '/', '=']) then
        Exit(False);
end;

{ ======================= Inicio y pantallas ======================= }

procedure TfrmMain.FormCreate(Sender: TObject);
var
  AppSvc: IFMXApplicationEventService;
begin
  Randomize;
  // Ícono de candado (Material Design)
  pthCandado.Data.Data := RUTA_CANDADO;
  pthCandadoDet.Data.Data := RUTA_CANDADO;
  pthNavContactos.Data.Data := ICONO_PERSONAS;
  pthNavProtegidos.Data.Data := RUTA_CANDADO;
  pthNavNuevo.Data.Data := ICONO_AGREGAR;
  pthNavCuenta.Data.Data := ICONO_PERSONA;
  lblTituloApp.TextSettings.Font.Style := [TFontStyle.fsBold];
  lblCuentaNombre.TextSettings.Font.Style := [TFontStyle.fsBold];
  lblCuentaIni.TextSettings.Font.Style := [TFontStyle.fsBold];
  FEtiquetaSel := -1;
  FPestana := 0;
  FEditando := -1;
  FAppActiva := True;
  if TPlatformServices.Current.SupportsPlatformService(IFMXApplicationEventService, AppSvc) then
    AppSvc.SetApplicationEventHandler(AppEvento);
  FLogin := TGoogleLogin.Create;
  lblGoogleLogo.TextSettings.Font.Style := [TFontStyle.fsBold];
  lblGoogleTit.TextSettings.Font.Style := [TFontStyle.fsBold];
  lblNombreDet.TextSettings.Font.Style := [TFontStyle.fsBold];
  lblInicialDet.TextSettings.Font.Style := [TFontStyle.fsBold];
  lblTituloLogin.TextSettings.Font.Style := [TFontStyle.fsBold];
  lblPedirTit.TextSettings.Font.Style := [TFontStyle.fsBold];
  FIntentos := 0;
  FBloqueadoHasta := 0;

  {$IFDEF ANDROID}
  // Huella del teléfono (Android 10 o superior)
  FBiometria := TBiometricAuth.Create(Self);   // solo Android
  FBiometria.PromptTitle := 'Contactos seguros';
  FBiometria.PromptDescription := 'Pon tu huella para entrar';
  // Android exige el texto del botón Cancelar; si falta, la huella no se
  // muestra y no dice nada. Se asigna por RTTI por si cambia el nombre.
  try
    SetStrProp(FBiometria, 'PromptCancelButtonText', 'Cancelar');
  except
    try
      SetStrProp(FBiometria, 'PromptNegativeButtonText', 'Cancelar');
    except
    end;
  end;
  // Nivel de seguridad de la biometría (se asigna por RTTI para no depender
  // del nombre exacto del valor en cada versión de Delphi)
  // Se aceptan sensores "fuertes" y "débiles": muchos lectores en pantalla
  // (como el de Infinix) no son clase fuerte y entonces no aparecían.
  try
    SetSetProp(FBiometria, 'BiometricStrengths', '[Strong,Weak]');
  except
    try
      SetSetProp(FBiometria, 'BiometricStrengths', '[Weak]');
    except
      // se queda el valor por defecto del componente
    end;
  end;
  FBiometria.OnAuthenticateSuccess := BiometriaOK;
  FBiometria.OnAuthenticateFail := BiometriaFallo;
  btnHuella.Visible := True;
  btnPedirHuella.Visible := True;
  {$ELSE}
  btnHuella.Visible := False;   // en Windows no hay lector de huella
  btnPedirHuella.Visible := False;
  {$ENDIF}

  MostrarPantalla(True);
  FormResize(nil);

  {$IFDEF ANDROID}
  // Si la huella ya está activada en este teléfono, se pide al abrir la app
  if TFile.Exists(RutaHuella) then
    TThread.ForceQueue(nil,
      procedure
      begin
        if layLogin.Visible then
          btnHuellaClick(nil);
      end, 600);
  {$ENDIF}
end;

procedure TfrmMain.FormResize(Sender: TObject);
var
  W: Single;
begin
  // Las 4 opciones de la barra inferior ocupan lo mismo
  W := ClientWidth / 4;
  layNavContactos.Width := W;
  layNavProtegidos.Width := W;
  layNavNuevo.Width := W;
  layNavCuenta.Width := W;
end;

procedure TfrmMain.MostrarPantalla(Login: Boolean);
begin
  layLogin.Visible := Login;
  layApp.Visible := not Login;
  layNuevo.Visible := False;
  layDetalle.Visible := False;
  layGoogle.Visible := False;
  layLlave.Visible := False;
  layRecuperar.Visible := False;
  recPedir.Visible := False;
  if Login then
  begin
    edtLlave.Text := '';
    chkVerPass.IsChecked := False;
    lblErrorLogin.Text := '';
    edtUsuario.SetFocus;
  end
  else
  begin
    FMostrarCifrado := True;
    if FGoogleNombre <> '' then
      lblHola.Text := 'Hola, ' + FGoogleNombre
    else
      lblHola.Text := 'Hola, ' + FUsuario;
    lblEstado.Text := 'Toca "Actualizar" para cargar tus contactos';
    SeleccionarPestana(0);
  end;
end;

{ ======================= Login ======================= }

// Ruta del archivo que permite entrar con huella (carpeta privada de la app)
function TfrmMain.RutaHuella: string;
begin
  Result := System.IOUtils.TPath.Combine(System.IOUtils.TPath.GetDocumentsPath, ARCHIVO_HUELLA);
end;

// Descifra la llave AES-128 guardada en CLAVE_ENVUELTA con la llave KEK
function TfrmMain.DesenvolverClave(const KEK: TBytes; const Envuelta: string): TBytes;
var
  Todo: TBytes;
  B64: TBase64Encoding;
begin
  B64 := Base64SinSaltos;
  try
    if Envuelta <> '' then
      Todo := B64.DecodeStringToBytes(Envuelta)
    else
      Todo := B64.DecodeStringToBytes(CLAVE_ENVUELTA);
  finally
    B64.Free;
  end;
  Result := AESDecryptCBC(Copy(Todo, 16, Length(Todo) - 16), KEK, Copy(Todo, 0, 16));
  if Length(Result) <> 16 then
    raise Exception.Create('Llave interna inválida');
end;

procedure TfrmMain.btnEntrarClick(Sender: TObject);
var
  KEK: TBytes;
begin
  if Now < FBloqueadoHasta then
    Exit;

  if (Trim(edtUsuario.Text) = '') or (edtLlave.Text = '') then
  begin
    lblErrorLogin.Text := 'Escribe tu usuario y tu contraseña';
    Exit;
  end;

  // usuario sin importar mayúsculas + contraseña exacta
  if ComprobarPassword(edtUsuario.Text, edtLlave.Text, KEK) then
  begin
    // Correcto: con el usuario+contraseña se desbloquea la llave AES
    FClaveAES := DesenvolverClave(KEK);
    FUsuario := Trim(edtUsuario.Text);
    FKEK := KEK;

    {$IFDEF ANDROID}
    // Activar la huella en este teléfono para la próxima vez
    try
      TFile.WriteAllText(RutaHuella, BytesToHex(KEK) + sLineBreak + FUsuario);
    except
      // si no se puede guardar, solo no habrá huella
    end;
    {$ENDIF}

    FIntentos := 0;
    edtLlave.Text := '';
    EntrarConGoogleGuardado;   // Google: sesión guardada o pedirla
  end
  else
  begin
    Inc(FIntentos);
    edtLlave.Text := '';
    if FIntentos >= MAX_INTENTOS then
    begin
      FBloqueadoHasta := IncSecond(Now, SEGUNDOS_BLOQUEO);
      btnEntrar.Enabled := False;
      btnHuella.Enabled := False;
      edtUsuario.Enabled := False;
      edtLlave.Enabled := False;
      btnRecuperar.Enabled := False;
      tmrBloqueo.Enabled := True;
      tmrBloqueoTimer(nil);
    end
    else
      lblErrorLogin.Text := Format('Usuario o contraseña incorrectos. Te quedan %d intentos.',
        [MAX_INTENTOS - FIntentos]);
  end;
end;

procedure TfrmMain.btnHuellaClick(Sender: TObject);
begin
  {$IFDEF ANDROID}
  if Now < FBloqueadoHasta then
    Exit;
  if not TFile.Exists(RutaHuella) then
  begin
    lblErrorLogin.Text := 'Entra una vez con usuario y contraseña para activar la huella.';
    Exit;
  end;
  FHuellaParaLlave := False;
  try
    if not FBiometria.CanAuthenticate then
    begin
      lblErrorLogin.Text := 'Este teléfono no tiene huella registrada o no es compatible. ' +
        'Registra tu huella en Ajustes > Seguridad.';
      Exit;
    end;
    lblErrorLogin.Text := 'Pon tu dedo en el lector de huella...';
    FBiometria.Authenticate;   // muestra el lector de huella del teléfono
  except
    on E: Exception do
      if Pos('USE_BIOMETRIC', E.Message) > 0 then
        lblErrorLogin.Text := 'Falta el permiso de huella: en RAD Studio marca ' +
          'Project > Options > Uses Permissions > Use biometric.'
      else
        lblErrorLogin.Text := 'No se pudo usar la huella: ' + E.Message;
  end;
  {$ENDIF}
end;

{$IFDEF ANDROID}
procedure TfrmMain.BiometriaOK(Sender: TObject);
begin
  TThread.Queue(nil,
    procedure
    var
      Partes: TArray<string>;
    begin
      if FHuellaParaLlave then
      begin
        // la huella sirvió en lugar de escribir la llave privada
        FHuellaParaLlave := False;
        LlaveAceptada;
        Exit;
      end;
      try
        Partes := StringReplace(TFile.ReadAllText(RutaHuella), #13, '', [rfReplaceAll]).Split([#10]);
        FKEK := HexABytes(Partes[0].Trim);
        FClaveAES := DesenvolverClave(FKEK);
        if Length(Partes) > 1 then
          FUsuario := Partes[1].Trim;
        FIntentos := 0;
        EntrarConGoogleGuardado;
      except
        lblErrorLogin.Text := 'No se pudo entrar con huella. Usa usuario y contraseña.';
      end;
    end);
end;
{$ENDIF}

procedure TfrmMain.edtLlaveKeyDown(Sender: TObject; var Key: Word;
  var KeyChar: Char; Shift: TShiftState);
begin
  if Key = vkReturn then
  begin
    Key := 0;
    btnEntrarClick(nil);
  end;
end;

procedure TfrmMain.tmrBloqueoTimer(Sender: TObject);
var
  Resta: Integer;
begin
  Resta := SecondsBetween(FBloqueadoHasta, Now);
  if Now >= FBloqueadoHasta then
  begin
    tmrBloqueo.Enabled := False;
    FIntentos := 0;
    btnEntrar.Enabled := True;
    btnHuella.Enabled := True;
    edtUsuario.Enabled := True;
    edtLlave.Enabled := True;
    btnRecuperar.Enabled := True;
    lblErrorLogin.Text := 'Puedes intentar de nuevo.';
    lblRecEstado.Text := 'Puedes intentar de nuevo.';
  end
  else
  begin
    lblErrorLogin.Text := Format('Demasiados intentos. Espera %d segundos.', [Resta + 1]);
    lblRecEstado.Text := lblErrorLogin.Text;
  end;
end;

procedure TfrmMain.btnSalirClick(Sender: TObject);
begin
  // Cerrar sesión: se borran de memoria la llave, los tokens y los datos
  FLogin.Detener;
  FEditando := -1;
  FLlaveVerificada := False;
  FClaveAES := nil;
  FKEK := nil;
  FAccessToken := '';
  FRefreshToken := '';
  FGoogleEmail := '';
  FGoogleNombre := '';
  FConfigRecurso := '';
  FConfigEtag := '';
  FConfigNota := '';
  FContactos := nil;
  FEtiquetas := nil;
  FEtiquetaSel := -1;
  edtBuscar.Text := '';
  hsbChips.Content.DeleteChildren;
  LimpiarLista;
  MostrarPantalla(True);
end;

{ ======================= Cargar contactos ======================= }

procedure TfrmMain.btnCargarClick(Sender: TObject);
begin
  if (FAccessToken = '') and (FRefreshToken = '') then
  begin
    MostrarGoogle;      // no hay sesión de Google: iniciarla
    Exit;
  end;

  btnCargar.Enabled := False;
  btnActualizarCuenta.Enabled := False;
  lblEstado.Text := 'Conectando con Google...';

  // La red se usa en segundo plano (Android no permite usarla en el hilo principal)
  TTask.Run(
    procedure
    var
      Msg: string;
    begin
      try
        DescargarDeGoogle;
        TThread.Synchronize(nil,
          procedure
          begin
            FEtiquetaSel := -1;
            ConstruirChips;
            if FAutoCifradas > 0 then
              ShowMessage(Format('Se encriptaron %d notas con ** en tu cuenta de Google.',
                [FAutoCifradas]));
            if FCodigoNuevo <> '' then
            begin
              ShowMessage('Tu código de recuperación es:' + sLineBreak + sLineBreak +
                FCodigoNuevo + sLineBreak + sLineBreak +
                'Anótalo en un lugar seguro. Sirve para crear una contraseña nueva ' +
                'si se te olvida (en Windows y en Android). No se vuelve a mostrar.');
              FCodigoNuevo := '';
            end;
            btnCargar.Enabled := True;
            btnActualizarCuenta.Enabled := True;
            if FPestana = 3 then
              MostrarCuenta
            else
              MostrarContactos;
          end);
      except
        on Ex: Exception do
        begin
          Msg := Ex.Message;
          TThread.Synchronize(nil,
            procedure
            begin
              btnCargar.Enabled := True;
              btnActualizarCuenta.Enabled := True;
              lblEstado.Text := 'Error al cargar';
              // La sesión guardada ya no sirve (se quitó el permiso): pedirla otra vez
              if (Pos('invalid_grant', Msg) > 0) or (Pos('venció', Msg) > 0) then
              begin
                try
                  TFile.Delete(RutaArchivo(ARCHIVO_TOKEN));
                except
                end;
                FRefreshToken := '';
                FAccessToken := '';
                MostrarGoogle;
                Exit;
              end;
              ShowMessage('No se pudieron leer los contactos:' + sLineBreak + Msg);
            end);
        end;
      end;
    end);
end;

{ ======================= Google People API ======================= }

// Devuelve un access token válido (lo renueva con el refresh token si venció)
function TfrmMain.ObtenerToken(Http: THTTPClient): string;
var
  Form: TStringList;
  Resp: IHTTPResponse;
  Json: TJSONValue;
begin
  if (FAccessToken <> '') and (Now < FTokenExpira) then
    Exit(FAccessToken);
  if FRefreshToken = '' then
    raise Exception.Create('La sesión de Google venció. Vuelve a iniciar sesión.');

  Form := TStringList.Create;
  try
    Form.Add('client_id=' + GOOGLE_CLIENT_ID);
    Form.Add('client_secret=' + GOOGLE_CLIENT_SECRET);
    Form.Add('refresh_token=' + FRefreshToken);
    Form.Add('grant_type=refresh_token');
    Resp := Http.Post('https://oauth2.googleapis.com/token', Form);
  finally
    Form.Free;
  end;
  if Resp.StatusCode <> 200 then
    raise Exception.Create('Token: ' + Resp.ContentAsString(TEncoding.UTF8));
  Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
  try
    FAccessToken := JS(Json, 'access_token');
    FTokenExpira := IncSecond(Now, StrToIntDef(JS(Json, 'expires_in'), 3600) - 120);
  finally
    Json.Free;
  end;
  Result := FAccessToken;
end;

procedure TfrmMain.DescargarDeGoogle;
var
  Http: THTTPClient;
  Resp: IHTTPResponse;
  Token, Url, PageToken, Nota: string;
  Json, Persona, Item: TJSONValue;
  Arr, Membresias: TJSONArray;
  Etiquetas: TArray<TEtiqueta>;
  Contactos: TArray<TContacto>;
  E: TEtiqueta;
  C: TContacto;
  Cabecera: TNetHeaders;
  i: Integer;
  Nueva: string;
  Info: TInfoNota;
begin
  FAutoCifradas := 0;
  FConfigRecurso := '';
  FConfigEtag := '';
  FConfigNota := '';
  Http := NuevoHttp;
  try
    // 1) Access token de la sesión de Google
    Token := ObtenerToken(Http);
    Cabecera := [TNetHeader.Create('Authorization', 'Bearer ' + Token)];

    // 2) Etiquetas (contact groups) creadas por el usuario
    Resp := Http.Get('https://people.googleapis.com/v1/contactGroups?pageSize=1000', nil, Cabecera);
    if Resp.StatusCode <> 200 then
      raise Exception.Create('Etiquetas: ' + Resp.ContentAsString(TEncoding.UTF8));

    Etiquetas := nil;
    Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
    try
      Arr := Json.FindValue('contactGroups') as TJSONArray;
      if Arr <> nil then
        for Item in Arr do
          if JS(Item, 'groupType') = 'USER_CONTACT_GROUP' then
          begin
            E.Nombre := JS(Item, 'formattedName');
            if E.Nombre = '' then
              E.Nombre := JS(Item, 'name');
            E.Recurso := JS(Item, 'resourceName');
            Etiquetas := Etiquetas + [E];
          end;
    finally
      Json.Free;
    end;

    // 3) Contactos (con paginación)
    Contactos := nil;
    PageToken := '';
    repeat
      Url := 'https://people.googleapis.com/v1/people/me/connections' +
        '?personFields=names,emailAddresses,phoneNumbers,biographies,memberships' +
        '&pageSize=1000';
      if PageToken <> '' then
        Url := Url + '&pageToken=' + TNetEncoding.URL.Encode(PageToken);

      Resp := Http.Get(Url, nil, Cabecera);
      if Resp.StatusCode <> 200 then
        raise Exception.Create('Contactos: ' + Resp.ContentAsString(TEncoding.UTF8));

      Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
      try
        Arr := Json.FindValue('connections') as TJSONArray;
        if Arr <> nil then
          for Persona in Arr do
          begin
            C.Recurso  := JS(Persona, 'resourceName');
            C.Etag     := JS(Persona, 'etag');
            C.Nombre   := JS(Persona, 'names[0].displayName');
            C.Nombres  := JS(Persona, 'names[0].givenName');
            C.Apellidos:= JS(Persona, 'names[0].familyName');
            C.Telefono := JS(Persona, 'phoneNumbers[0].value');
            C.Correo   := JS(Persona, 'emailAddresses[0].value');
            Nota       := JS(Persona, 'biographies[0].value');
            C.Nota := Nota;

            C.Etiquetas := nil;
            Membresias := Persona.FindValue('memberships') as TJSONArray;
            if Membresias <> nil then
              for Item in Membresias do
                C.Etiquetas := C.Etiquetas +
                  [JS(Item, 'contactGroupMembership.contactGroupResourceName')];

            // El contacto de configuración no se muestra en la lista
            if (C.Nombre = CONFIG_NOMBRE) or C.Nota.StartsWith(CONFIG_PREFIJO) then
            begin
              FConfigRecurso := C.Recurso;
              FConfigEtag := C.Etag;
              FConfigNota := C.Nota;
              Continue;
            end;

            Contactos := Contactos + [C];
          end;
        PageToken := JS(Json, 'nextPageToken');
      finally
        Json.Free;
      end;
    until PageToken = '';

    FEtiquetas := Etiquetas;
    FContactos := Contactos;

    // 4) Contraseña nueva y código de recuperación: iguales en Windows y Android
    if Length(FKEK) = 16 then
    try
      SincronizarSeguridad(Http);
    except
      // si falla, se intenta la próxima vez
    end;

    // 5) Si hay llave guardada en Google (se cambió desde la app), usarla
    if (LineaConfig(CONFIG_PREFIJO) <> '') and (Length(FKEK) = 16) then
    try
      FClaveAES := DesenvolverClave(FKEK, LineaConfig(CONFIG_PREFIJO));
    except
      // otra contraseña de app: se queda la llave actual
    end;

    // 6) Encriptar en Gmail las notas con ** que todavía estén en texto normal
    for i := 0 to High(FContactos) do
      if Pos('**', FContactos[i].Nota) > 0 then
      begin
        Info := Default(TInfoNota);
        Nueva := ProcesarNota(FContactos[i].Nota, True, FClaveAES, Info);
        if Info.HuboPlanos and ActualizarNota(Http, i, Nueva) then
          Inc(FAutoCifradas);
      end;
  finally
    Http.Free;
  end;
end;

// Cambia la nota (biographies) de un contacto en Google
function TfrmMain.ActualizarNota(Http: THTTPClient; Indice: Integer; const Nueva: string): Boolean;
var
  Cuerpo, Obj: TJSONObject;
  Datos: TStringStream;
  Resp: IHTTPResponse;
  Json: TJSONValue;
  Cabecera: TNetHeaders;
begin
  Result := False;
  if FContactos[Indice].Recurso = '' then
    Exit;
  Cabecera := [TNetHeader.Create('Authorization', 'Bearer ' + ObtenerToken(Http)),
               TNetHeader.Create('Content-Type', 'application/json; charset=utf-8')];
  Cuerpo := TJSONObject.Create;
  try
    Cuerpo.AddPair('etag', FContactos[Indice].Etag);
    Obj := TJSONObject.Create;
    Obj.AddPair('value', Nueva);
    Obj.AddPair('contentType', 'TEXT_PLAIN');
    Cuerpo.AddPair('biographies', TJSONArray.Create(Obj));
    Datos := TStringStream.Create(Cuerpo.ToJSON, TEncoding.UTF8);
  finally
    Cuerpo.Free;
  end;
  try
    Resp := Http.Patch('https://people.googleapis.com/v1/' + FContactos[Indice].Recurso +
      ':updateContact?updatePersonFields=biographies', Datos, nil, Cabecera);
  finally
    Datos.Free;
  end;
  if Resp.StatusCode = 200 then
  begin
    FContactos[Indice].Nota := Nueva;
    Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
    try
      FContactos[Indice].Etag := JS(Json, 'etag');
    finally
      Json.Free;
    end;
    Result := True;
  end;
end;

// Cifra la llave AES con la KEK: Base64(IV + AES-CBC(llave))
function TfrmMain.Envolver(const Clave, KEK: TBytes): string;
var
  IV: TBytes;
  i: Integer;
  B64: TBase64Encoding;
begin
  SetLength(IV, 16);
  for i := 0 to 15 do
    IV[i] := Random(256);
  B64 := Base64SinSaltos;
  try
    Result := B64.EncodeBytesToString(IV + AESEncryptCBC(Clave, KEK, IV));
  finally
    B64.Free;
  end;
end;

// Guarda la llave envuelta en el contacto de configuración (lo crea si no existe)
procedure TfrmMain.GuardarConfig(Http: THTTPClient; const Nota: string);
var
  Cuerpo, Obj: TJSONObject;
  Datos: TStringStream;
  Resp: IHTTPResponse;
  Json: TJSONValue;
  Cabecera: TNetHeaders;
begin
  Cabecera := [TNetHeader.Create('Authorization', 'Bearer ' + ObtenerToken(Http)),
               TNetHeader.Create('Content-Type', 'application/json; charset=utf-8')];
  Cuerpo := TJSONObject.Create;
  try
    if FConfigRecurso <> '' then
      Cuerpo.AddPair('etag', FConfigEtag)
    else
    begin
      Obj := TJSONObject.Create;
      Obj.AddPair('givenName', CONFIG_NOMBRE);
      Cuerpo.AddPair('names', TJSONArray.Create(Obj));
    end;
    Obj := TJSONObject.Create;
    Obj.AddPair('value', Nota);
    Obj.AddPair('contentType', 'TEXT_PLAIN');
    Cuerpo.AddPair('biographies', TJSONArray.Create(Obj));
    Datos := TStringStream.Create(Cuerpo.ToJSON, TEncoding.UTF8);
  finally
    Cuerpo.Free;
  end;
  try
    if FConfigRecurso <> '' then
      Resp := Http.Patch('https://people.googleapis.com/v1/' + FConfigRecurso +
        ':updateContact?updatePersonFields=biographies', Datos, nil, Cabecera)
    else
      Resp := Http.Post('https://people.googleapis.com/v1/people:createContact',
        Datos, nil, Cabecera);
  finally
    Datos.Free;
  end;
  if Resp.StatusCode <> 200 then
    raise Exception.Create('No se pudo guardar la llave en Google: ' +
      Resp.ContentAsString(TEncoding.UTF8));
  Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
  try
    FConfigRecurso := JS(Json, 'resourceName');
    FConfigEtag := JS(Json, 'etag');
    FConfigNota := Nota;
  finally
    Json.Free;
  end;
end;

{ ======================= Notas protegidas ======================= }

function TfrmMain.EsEtiquetaDeUsuario(const Recurso: string): Boolean;
var
  E: TEtiqueta;
begin
  Result := False;
  for E in FEtiquetas do
    if E.Recurso = Recurso then
      Exit(True);
end;

function TfrmMain.TieneEtiqueta(const C: TContacto; const Recurso: string): Boolean;
var
  R: string;
begin
  Result := False;
  for R in C.Etiquetas do
    if ((Recurso = '') and EsEtiquetaDeUsuario(R)) or (R = Recurso) then
      Exit(True);
end;

// Un dato marcado con **
// Un dato marcado con **.  Cifrar=True: dejarlo cifrado; False: descifrarlo.
function TfrmMain.ProcesarDato(const Dato: string; Cifrar: Boolean; const Clave: TBytes;
  var Info: TInfoNota): string;
begin
  if PareceCifrado(Dato) then
  begin
    if Cifrar then
      Exit(Dato);                       // ya está cifrado
    try
      Result := DescifrarTexto(Dato, Clave);
    except
      Info.HuboFallos := True;          // otra llave: se deja como está
      Result := Dato;
    end;
  end
  else
  begin
    if Cifrar then
    begin
      Info.HuboPlanos := True;          // estaba en texto normal: se cifra
      Result := CifrarTexto(Dato, Clave);
    end
    else
      Result := Dato;
  end;
end;

// Busca el indicador ** en la nota y cifra / descifra el dato que sigue:
//   user **[jose]   -> dato entre corchetes
//   user **jose     -> dato = resto de la línea
function TfrmMain.ProcesarNota(const Nota: string; Cifrar: Boolean; const Clave: TBytes;
  var Info: TInfoNota): string;
var
  i, j, k: Integer;
begin
  Result := '';
  i := 1;
  while i <= Length(Nota) do
  begin
    if (i < Length(Nota)) and (Nota[i] = '*') and (Nota[i + 1] = '*') then
    begin
      // saltar espacios después de **
      j := i + 2;
      while (j <= Length(Nota)) and (Nota[j] = ' ') do
        Inc(j);

      if (j <= Length(Nota)) and (Nota[j] = '[') then
      begin
        // Forma 1:  **[dato]
        k := j + 1;
        while (k <= Length(Nota)) and (Nota[k] <> ']') do
          Inc(k);
        if k <= Length(Nota) then
        begin
          Result := Result + '**[' + ProcesarDato(Trim(Copy(Nota, j + 1, k - j - 1)), Cifrar, Clave, Info) + ']';
          i := k + 1;
          Continue;
        end;
      end
      else
      begin
        // Forma 2:  **dato  (hasta el final de la línea)
        k := j;
        while (k <= Length(Nota)) and not CharInSet(Nota[k], [#13, #10]) do
          Inc(k);
        if Trim(Copy(Nota, j, k - j)) <> '' then
        begin
          Result := Result + '**' + ProcesarDato(Trim(Copy(Nota, j, k - j)), Cifrar, Clave, Info);
          i := k;
          Continue;
        end;
      end;
    end;
    Result := Result + Nota[i];
    Inc(i);
  end;
end;

{ ======================= Lista estilo "Contactos" ======================= }

function TieneProtegidos(const C: TContacto): Boolean;
begin
  Result := Pos('**', C.Nota) > 0;
end;

function Inicial(const Nombre: string): string;
var
  T: string;
begin
  T := Trim(Nombre);
  if T = '' then
    Exit('#');
  Result := UpperCase(T.Substring(0, 1));
  // quitar acentos de la letra para agrupar
  if Pos(Result, 'ÁÀÄÂ') > 0 then Result := 'A'
  else if Pos(Result, 'ÉÈËÊ') > 0 then Result := 'E'
  else if Pos(Result, 'ÍÌÏÎ') > 0 then Result := 'I'
  else if Pos(Result, 'ÓÒÖÔ') > 0 then Result := 'O'
  else if Pos(Result, 'ÚÙÜÛ') > 0 then Result := 'U';
  if not (CharInSet(Result[1], ['A'..'Z']) or (Result = 'Ñ')) then
    Result := '#';
end;

function ColorAvatar(const Nombre: string): TAlphaColor;
var
  i, Suma: Integer;
begin
  Suma := 0;
  for i := 1 to Length(Nombre) do
    Inc(Suma, Ord(Nombre[i]));
  Result := COLORES_AVATAR[Suma mod Length(COLORES_AVATAR)];
end;

function TfrmMain.CrearCandado(AOwner: TFmxObject; Tam: Single; Color: TAlphaColor): TPath;
begin
  Result := TPath.Create(AOwner);
  Result.Parent := AOwner;
  Result.Data.Data := RUTA_CANDADO;
  Result.WrapMode := TPathWrapMode.Fit;
  Result.Fill.Color := Color;
  Result.Stroke.Kind := TBrushKind.None;
  Result.Width := Tam;
  Result.Height := Tam;
  Result.HitTest := False;
end;

procedure TfrmMain.LimpiarLista;
begin
  vsbContactos.Content.DeleteChildren;
  FOrden := 0;
end;

// Chips de etiquetas: "Todos" + una por etiqueta
procedure TfrmMain.ConstruirChips;

  procedure Chip(const Texto: string; Valor: Integer; X: Single);
  var
    R: TRectangle;
    L: TLabel;
  begin
    R := TRectangle.Create(hsbChips);
    R.Parent := hsbChips;
    R.Align := TAlignLayout.Left;
    R.Position.X := X;
    R.Margins.Right := 8;
    R.Width := Length(Texto) * 8 + 32;
    R.XRadius := 16;
    R.YRadius := 16;
    R.Tag := Valor;
    R.HitTest := True;
    R.Cursor := crHandPoint;
    R.OnClick := ChipClick;

    L := TLabel.Create(R);
    L.Parent := R;
    L.Align := TAlignLayout.Client;
    L.StyledSettings := L.StyledSettings - [TStyledSetting.Size, TStyledSetting.FontColor];
    L.TextSettings.Font.Size := 13;
    L.TextSettings.FontColor := COLOR_TEXTO;
    L.TextSettings.HorzAlign := TTextAlign.Center;
    L.Text := Texto;
  end;

var
  i: Integer;
begin
  hsbChips.BeginUpdate;
  try
    hsbChips.Content.DeleteChildren;
    Chip('Todos', -1, 0);
    for i := 0 to High(FEtiquetas) do
      Chip(FEtiquetas[i].Nombre, i, (i + 1) * 1000);
  finally
    hsbChips.EndUpdate;
  end;
  PintarChips;
end;

// Colorea el chip seleccionado (sin volver a crearlos)
procedure TfrmMain.PintarChips;
var
  i: Integer;
  R: TRectangle;
begin
  for i := 0 to hsbChips.Content.ChildrenCount - 1 do
    if hsbChips.Content.Children[i] is TRectangle then
    begin
      R := TRectangle(hsbChips.Content.Children[i]);
      if R.Tag = FEtiquetaSel then
      begin
        R.Fill.Color := $FF2F6FDB;
        R.Stroke.Kind := TBrushKind.None;
      end
      else
      begin
        R.Fill.Color := COLOR_SUPERFICIE;
        R.Stroke.Kind := TBrushKind.Solid;
        R.Stroke.Color := $FF34343A;
      end;
    end;
end;

procedure TfrmMain.ChipClick(Sender: TObject);
begin
  FEtiquetaSel := TFmxObject(Sender).Tag;
  PintarChips;
  MostrarContactos;
end;

procedure TfrmMain.AgregarFila(Indice: Integer);
var
  C: TContacto;
  Card, Franja, Avatar, Insignia: TRectangle;
  LIni, LNom, LSub, LIns, LFlecha: TLabel;
  Textos: TLayout;
  Protegido: Boolean;
  Lck: TPath;
begin
  C := FContactos[Indice];
  Protegido := TieneProtegidos(C);

  // Tarjeta (se toca para abrir la ficha)
  Card := TRectangle.Create(vsbContactos);
  Card.Parent := vsbContactos;
  Card.Align := TAlignLayout.Top;
  Inc(FOrden);
  Card.Position.Y := FOrden * 1000;
  Card.Height := 70;
  Card.Margins.Bottom := 8;
  Card.XRadius := 14;
  Card.YRadius := 14;
  Card.Stroke.Kind := TBrushKind.None;
  if Protegido then
    Card.Fill.Color := $FF1E1830
  else
    Card.Fill.Color := COLOR_SUPERFICIE;
  Card.Tag := Indice;
  Card.HitTest := True;
  Card.Cursor := crHandPoint;
  Card.OnClick := FilaClick;

  // Franja morada a la izquierda para los protegidos
  if Protegido then
  begin
    Franja := TRectangle.Create(Card);
    Franja.Parent := Card;
    Franja.Align := TAlignLayout.Left;
    Franja.Width := 5;
    Franja.Margins.Rect := RectF(0, 10, 0, 10);
    Franja.Fill.Color := COLOR_PROTEGIDO;
    Franja.Stroke.Kind := TBrushKind.None;
    Franja.XRadius := 2;
    Franja.YRadius := 2;
    Franja.HitTest := False;
  end;

  // Avatar cuadrado redondeado
  Avatar := TRectangle.Create(Card);
  Avatar.Parent := Card;
  Avatar.Align := TAlignLayout.Left;
  Avatar.Width := 46;
  Avatar.Margins.Rect := RectF(12, 12, 14, 12);
  Avatar.XRadius := 13;
  Avatar.YRadius := 13;
  Avatar.Stroke.Kind := TBrushKind.None;
  Avatar.HitTest := False;
  if Protegido then
  begin
    Avatar.Fill.Color := COLOR_PROTEGIDO;
    Lck := CrearCandado(Avatar, 22, TAlphaColors.White);
    Lck.Align := TAlignLayout.Center;
  end
  else
  begin
    Avatar.Fill.Color := ColorAvatar(C.Nombre);
    LIni := TLabel.Create(Avatar);
    LIni.Parent := Avatar;
    LIni.Align := TAlignLayout.Client;
    LIni.StyledSettings := LIni.StyledSettings -
      [TStyledSetting.Size, TStyledSetting.Style, TStyledSetting.FontColor];
    LIni.TextSettings.Font.Size := 19;
    LIni.TextSettings.Font.Style := [TFontStyle.fsBold];
    LIni.TextSettings.FontColor := TAlphaColors.White;
    LIni.TextSettings.HorzAlign := TTextAlign.Center;
    LIni.Text := Inicial(C.Nombre);
  end;

  // A la derecha: insignia "Protegido" o flecha
  if Protegido then
  begin
    Insignia := TRectangle.Create(Card);
    Insignia.Parent := Card;
    Insignia.Align := TAlignLayout.Right;
    Insignia.Width := 82;
    Insignia.Margins.Rect := RectF(6, 23, 12, 23);
    Insignia.XRadius := 12;
    Insignia.YRadius := 12;
    Insignia.Fill.Color := COLOR_PROTEGIDO;
    Insignia.Stroke.Kind := TBrushKind.None;
    Insignia.HitTest := False;
    LIns := TLabel.Create(Insignia);
    LIns.Parent := Insignia;
    LIns.Align := TAlignLayout.Client;
    LIns.StyledSettings := LIns.StyledSettings - [TStyledSetting.Size, TStyledSetting.FontColor];
    LIns.TextSettings.Font.Size := 11;
    LIns.TextSettings.FontColor := TAlphaColors.White;
    LIns.TextSettings.HorzAlign := TTextAlign.Center;
    LIns.Text := 'Protegido';
  end
  else
  begin
    LFlecha := TLabel.Create(Card);
    LFlecha.Parent := Card;
    LFlecha.Align := TAlignLayout.Right;
    LFlecha.Width := 30;
    LFlecha.StyledSettings := LFlecha.StyledSettings - [TStyledSetting.Size, TStyledSetting.FontColor];
    LFlecha.TextSettings.Font.Size := 24;
    LFlecha.TextSettings.FontColor := COLOR_TEXTO2;
    LFlecha.Text := '›';
  end;

  // Nombre y teléfono
  Textos := TLayout.Create(Card);
  Textos.Parent := Card;
  Textos.Align := TAlignLayout.Client;
  Textos.HitTest := False;

  LNom := TLabel.Create(Textos);
  LNom.Parent := Textos;
  LNom.Align := TAlignLayout.Top;
  LNom.Margins.Top := 13;
  LNom.Height := 24;
  LNom.StyledSettings := LNom.StyledSettings - [TStyledSetting.Size, TStyledSetting.FontColor];
  LNom.TextSettings.Font.Size := 16;
  LNom.TextSettings.FontColor := COLOR_TEXTO;
  LNom.TextSettings.Trimming := TTextTrimming.Character;
  LNom.Text := C.Nombre;

  LSub := TLabel.Create(Textos);
  LSub.Parent := Textos;
  LSub.Align := TAlignLayout.Top;
  LSub.Height := 20;
  LSub.StyledSettings := LSub.StyledSettings - [TStyledSetting.Size, TStyledSetting.FontColor];
  LSub.TextSettings.Font.Size := 13;
  LSub.TextSettings.FontColor := COLOR_TEXTO2;
  if C.Telefono <> '' then
    LSub.Text := C.Telefono
  else
    LSub.Text := C.Correo;
end;

procedure TfrmMain.MostrarContactos;
var
  Filtro: string;
  Orden: TArray<Integer>;
  i, j, t: Integer;
  Lbl: TLabel;
  Pasa: Boolean;
begin
  Filtro := LowerCase(Trim(edtBuscar.Text));

  // Elegir los contactos: etiqueta (chip), búsqueda y pestaña "Protegidos"
  Orden := nil;
  for i := 0 to High(FContactos) do
  begin
    Pasa := (FEtiquetaSel < 0) or
            TieneEtiqueta(FContactos[i], FEtiquetas[FEtiquetaSel].Recurso);
    if Pasa and (Filtro <> '') then
      Pasa := Pos(Filtro, LowerCase(FContactos[i].Nombre)) > 0;
    if Pasa and (FPestana = 1) then
      Pasa := TieneProtegidos(FContactos[i]);
    if Pasa then
      Orden := Orden + [i];
  end;

  // Ordenar por nombre (A-Z)
  for i := 1 to High(Orden) do
  begin
    t := Orden[i];
    j := i - 1;
    while (j >= 0) and (CompareText(FContactos[Orden[j]].Nombre, FContactos[t].Nombre) > 0) do
    begin
      Orden[j + 1] := Orden[j];
      Dec(j);
    end;
    Orden[j + 1] := t;
  end;

  vsbContactos.BeginUpdate;
  try
    LimpiarLista;
    for i in Orden do
      AgregarFila(i);

    if Length(Orden) = 0 then
    begin
      Lbl := TLabel.Create(vsbContactos);
      Lbl.Parent := vsbContactos;
      Lbl.Align := TAlignLayout.Top;
      Lbl.Height := 80;
      Lbl.StyledSettings := Lbl.StyledSettings - [TStyledSetting.FontColor];
      Lbl.TextSettings.FontColor := COLOR_TEXTO2;
      Lbl.TextSettings.HorzAlign := TTextAlign.Center;
      if Length(FContactos) = 0 then
        Lbl.Text := 'Toca "Actualizar" para cargar tus contactos'
      else
        Lbl.Text := 'No hay contactos para mostrar';
    end;
  finally
    vsbContactos.EndUpdate;
  end;

  if FPestana = 1 then
    lblEstado.Text := Format('%d contactos protegidos', [Length(Orden)])
  else
    lblEstado.Text := Format('%d contactos', [Length(Orden)]);
end;

procedure TfrmMain.FilaClick(Sender: TObject);
begin
  AbrirDetalle(TFmxObject(Sender).Tag);
end;

procedure TfrmMain.edtBuscarChangeTracking(Sender: TObject);
begin
  if Length(FContactos) > 0 then
    MostrarContactos;
end;

{ ======================= Barra inferior y Cuenta ======================= }

procedure TfrmMain.SeleccionarPestana(Pestana: Integer);

  procedure Pintar(P: TPath; L: TLabel; Activo: Boolean);
  var
    Col: TAlphaColor;
  begin
    if Activo then Col := COLOR_AZUL else Col := COLOR_TEXTO2;
    P.Fill.Color := Col;
    L.TextSettings.FontColor := Col;
  end;

begin
  FPestana := Pestana;
  Pintar(pthNavContactos, lblNavContactos, Pestana = 0);
  Pintar(pthNavProtegidos, lblNavProtegidos, Pestana = 1);
  Pintar(pthNavNuevo, lblNavNuevo, False);
  Pintar(pthNavCuenta, lblNavCuenta, Pestana = 3);

  case Pestana of
    0: lblTituloApp.Text := 'Mis contactos';
    1: lblTituloApp.Text := 'Contactos protegidos';
    3: lblTituloApp.Text := 'Mi cuenta';
  end;

  // La lista se ve en Contactos y Protegidos; la cuenta en Cuenta
  recBuscar.Visible := Pestana <> 3;
  hsbChips.Visible := Pestana <> 3;
  lblEstado.Visible := Pestana <> 3;
  vsbContactos.Visible := Pestana <> 3;
  layCuenta.Visible := Pestana = 3;

  if Pestana = 3 then
    MostrarCuenta
  else
    MostrarContactos;
end;

procedure TfrmMain.NavClick(Sender: TObject);
begin
  case TFmxObject(Sender).Tag of
    0: SeleccionarPestana(0);
    1: SeleccionarPestana(1);
    2: btnNuevoClick(nil);
    3: SeleccionarPestana(3);
  end;
end;

procedure TfrmMain.MostrarCuenta;
var
  n, i: Integer;
  Huella, CodigoRec: string;
begin
  lblCuentaIni.Text := Inicial(FUsuario);
  lblCuentaNombre.Text := FUsuario;
  n := 0;
  for i := 0 to High(FContactos) do
    if TieneProtegidos(FContactos[i]) then
      Inc(n);
  if LeerArchivo(ARCHIVO_RECUPERA) <> '' then
    CodigoRec := 'creado'
  else
    CodigoRec := 'pendiente';
  {$IFDEF ANDROID}
  if TFile.Exists(RutaHuella) then
    Huella := 'Activada en este teléfono'
  else
    Huella := 'No activada';
  {$ELSE}
  Huella := 'No disponible en Windows';
  {$ENDIF}
  lblCuentaInfo.Text :=
    'Google: ' + FGoogleEmail + sLineBreak +
    Format('%d contactos  ·  %d protegidos  ·  %d etiquetas',
      [Length(FContactos), n, Length(FEtiquetas)]) + sLineBreak + sLineBreak +
    'Cifrado: AES-128 activo' + sLineBreak +
    'Huella: ' + Huella + sLineBreak +
    'Código de recuperación: ' + CodigoRec;
end;

{ ======================= Detalle del contacto ======================= }

procedure TfrmMain.AbrirDetalle(Indice: Integer);
begin
  FActual := Indice;
  FMostrarCifrado := True;          // al abrir, los datos protegidos se ven cifrados
  MostrarDetalle;
  vsbDetalle.ViewportPosition := PointF(0, 0);
  layApp.Visible := False;
  layDetalle.Visible := True;
end;

procedure TfrmMain.MostrarDetalle;
var
  C: TContacto;
  Protegido: Boolean;
  Texto: string;
  Info: TInfoNota;
begin
  C := FContactos[FActual];
  Protegido := TieneProtegidos(C);

  lblNombreDet.Text := C.Nombre;
  if Protegido then
  begin
    cirAvatarDet.Fill.Color := COLOR_PROTEGIDO;
    lblInicialDet.Visible := False;
    pthCandadoDet.Visible := True;
    lblEstadoDet.TextSettings.FontColor := COLOR_PROTEGIDO;
    if FMostrarCifrado then
      lblEstadoDet.Text := 'Datos protegidos con AES-128'
    else
      lblEstadoDet.Text := 'Datos visibles';
  end
  else
  begin
    cirAvatarDet.Fill.Color := ColorAvatar(C.Nombre);
    lblInicialDet.Text := Inicial(C.Nombre);
    lblInicialDet.Visible := True;
    pthCandadoDet.Visible := False;
    lblEstadoDet.TextSettings.FontColor := COLOR_TEXTO2;
    lblEstadoDet.Text := 'Sin datos protegidos';
  end;

  Texto := '';
  if C.Telefono <> '' then
    Texto := Texto + 'Teléfono' + sLineBreak + C.Telefono + sLineBreak + sLineBreak;
  if C.Correo <> '' then
    Texto := Texto + 'Correo' + sLineBreak + C.Correo + sLineBreak;
  if Texto = '' then
    Texto := 'Sin teléfono ni correo';
  lblInfoDet.Text := Texto.TrimRight;

  Info := Default(TInfoNota);
  if C.Nota <> '' then
    lblNotasDet.Text := ProcesarNota(C.Nota, FMostrarCifrado, FClaveAES, Info)
  else
    lblNotasDet.Text := 'Sin notas';
  if Info.HuboFallos and not FMostrarCifrado then
    lblEstadoDet.Text := 'Algunos datos se cifraron con otra llave';

  // Ajustar alturas al texto
  lblInfoDet.Height := 22 * (Length(StringReplace(lblInfoDet.Text, #13, '', [rfReplaceAll]).Split([#10])) + 1);
  recInfoDet.Height := lblInfoDet.Height + 28;
  lblNotasDet.Height := 22 * (Length(StringReplace(lblNotasDet.Text, #13, '', [rfReplaceAll]).Split([#10])) +
    Length(lblNotasDet.Text) div 34 + 1);
  recNotasDet.Height := 28 + 26 + lblNotasDet.Height + 12 + 48;

  btnMostrarDet.Visible := Protegido;
  if FMostrarCifrado then
    btnMostrarDet.Text := 'Mostrar datos protegidos'
  else
    btnMostrarDet.Text := 'Ocultar datos protegidos';
end;

procedure TfrmMain.btnMostrarDetClick(Sender: TObject);
begin
  if FMostrarCifrado then
    PedirLlave(PEDIR_MOSTRAR)      // para ver los datos se pide la llave privada
  else
  begin
    FMostrarCifrado := True;
    MostrarDetalle;
  end;
end;

procedure TfrmMain.btnVolverClick(Sender: TObject);
begin
  layDetalle.Visible := False;
  layApp.Visible := True;
  FMostrarCifrado := True;
end;

// Botón "atrás" de Android
procedure TfrmMain.FormKeyUp(Sender: TObject; var Key: Word; var KeyChar: Char;
  Shift: TShiftState);
begin
  if Key = vkHardwareBack then
  begin
    if recPedir.Visible then
    begin
      btnPedirCancelarClick(nil);
      Key := 0;
    end
    else if layDetalle.Visible then
    begin
      btnVolverClick(nil);
      Key := 0;
    end
    else if layNuevo.Visible then
    begin
      btnCancelarClick(nil);
      Key := 0;
    end
    else if layLlave.Visible then
    begin
      btnCancelarLlaveClick(nil);
      Key := 0;
    end
    else if layRecuperar.Visible then
    begin
      btnCancelarRecClick(nil);
      Key := 0;
    end;
  end;
end;

{ ======================= Nuevo contacto ======================= }

// Cifra todos los datos marcados con ** (para guardarlos protegidos en Gmail)
function TfrmMain.NotaParaGuardar(const Nota: string): string;
var
  Info: TInfoNota;
begin
  Info := Default(TInfoNota);
  Result := ProcesarNota(Nota, True, FClaveAES, Info);
end;

// Crea el contacto con la People API y lo agrega a la etiqueta.
// Devuelve el resourceName del contacto (people/c...).
function TfrmMain.CrearContactoEnGoogle(const N: TNuevoContacto): string;
var
  Http: THTTPClient;
  Resp: IHTTPResponse;
  Token: string;
  Cuerpo, Obj: TJSONObject;
  Arr: TJSONArray;
  Datos: TStringStream;
  Json: TJSONValue;
  Cabecera: TNetHeaders;
begin
  Http := NuevoHttp;
  try
    Token := ObtenerToken(Http);
    Cabecera := [TNetHeader.Create('Authorization', 'Bearer ' + Token),
                 TNetHeader.Create('Content-Type', 'application/json; charset=utf-8')];

    // JSON del contacto
    Cuerpo := TJSONObject.Create;
    try
      Obj := TJSONObject.Create;
      Obj.AddPair('givenName', N.Nombre);
      if N.Apellido <> '' then
        Obj.AddPair('familyName', N.Apellido);
      Cuerpo.AddPair('names', TJSONArray.Create(Obj));

      if N.Telefono <> '' then
      begin
        Obj := TJSONObject.Create;
        Obj.AddPair('value', N.Telefono);
        Cuerpo.AddPair('phoneNumbers', TJSONArray.Create(Obj));
      end;

      if N.Correo <> '' then
      begin
        Obj := TJSONObject.Create;
        Obj.AddPair('value', N.Correo);
        Cuerpo.AddPair('emailAddresses', TJSONArray.Create(Obj));
      end;

      if N.Nota <> '' then
      begin
        Obj := TJSONObject.Create;
        Obj.AddPair('value', N.Nota);
        Obj.AddPair('contentType', 'TEXT_PLAIN');
        Cuerpo.AddPair('biographies', TJSONArray.Create(Obj));
      end;

      Datos := TStringStream.Create(Cuerpo.ToJSON, TEncoding.UTF8);
    finally
      Cuerpo.Free;
    end;

    try
      Resp := Http.Post('https://people.googleapis.com/v1/people:createContact',
        Datos, nil, Cabecera);
    finally
      Datos.Free;
    end;
    if Resp.StatusCode <> 200 then
      raise Exception.Create('Crear contacto: ' + Resp.ContentAsString(TEncoding.UTF8));

    Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
    try
      Result := JS(Json, 'resourceName');
    finally
      Json.Free;
    end;

    // Agregar a la etiqueta elegida
    if (N.Etiqueta <> '') and (Result <> '') then
    begin
      Cuerpo := TJSONObject.Create;
      try
        Arr := TJSONArray.Create;
        Arr.Add(Result);
        Cuerpo.AddPair('resourceNamesToAdd', Arr);
        Datos := TStringStream.Create(Cuerpo.ToJSON, TEncoding.UTF8);
      finally
        Cuerpo.Free;
      end;
      try
        Resp := Http.Post('https://people.googleapis.com/v1/' + N.Etiqueta + '/members:modify',
          Datos, nil, Cabecera);
      finally
        Datos.Free;
      end;
      if Resp.StatusCode <> 200 then
        raise Exception.Create('Contacto creado, pero no se pudo poner la etiqueta: ' +
          Resp.ContentAsString(TEncoding.UTF8));
    end;
  finally
    Http.Free;
  end;
end;

procedure TfrmMain.btnNuevoClick(Sender: TObject);
var
  E: TEtiqueta;
begin
  if (FAccessToken = '') and (FRefreshToken = '') then
  begin
    MostrarGoogle;
    Exit;
  end;

  FEditando := -1;
  FLlaveVerificada := False;
  lblTituloNuevo.Text := 'Nuevo contacto';
  btnGuardar.Text := 'Guardar en Google';
  lblEtiquetaNuevo.Visible := True;
  cmbEtiquetaNuevo.Visible := True;
  edtNombre.Text := '';
  edtApellido.Text := '';
  edtTelefono.Text := '';
  edtCorreo.Text := '';
  memNota.Lines.Clear;
  chkCifrar.IsChecked := True;

  cmbEtiquetaNuevo.Items.Clear;
  cmbEtiquetaNuevo.Items.Add('(Sin etiqueta)');
  for E in FEtiquetas do
    cmbEtiquetaNuevo.Items.Add(E.Nombre);
  // proponer la etiqueta que se está viendo
  // proponer la etiqueta del chip seleccionado
  if FEtiquetaSel >= 0 then
    cmbEtiquetaNuevo.ItemIndex := FEtiquetaSel + 1
  else
    cmbEtiquetaNuevo.ItemIndex := 0;

  layApp.Visible := False;
  layNuevo.Visible := True;
  edtNombre.SetFocus;
end;

procedure TfrmMain.btnCancelarClick(Sender: TObject);
begin
  layNuevo.Visible := False;
  FLlaveVerificada := False;
  if (FEditando >= 0) and (FEditando <= High(FContactos)) then
  begin
    FActual := FEditando;
    FEditando := -1;
    FMostrarCifrado := True;
    MostrarDetalle;
    layDetalle.Visible := True;     // regresar a la ficha del contacto
  end
  else
  begin
    FEditando := -1;
    layApp.Visible := True;
  end;
end;

procedure TfrmMain.btnGuardarClick(Sender: TObject);
var
  N: TNuevoContacto;
  C: TContacto;
begin
  N.Nombre   := Trim(edtNombre.Text);
  N.Apellido := Trim(edtApellido.Text);
  N.Telefono := Trim(edtTelefono.Text);
  N.Correo   := Trim(edtCorreo.Text);
  N.Nota     := memNota.Text.Trim;

  if N.Nombre = '' then
  begin
    ShowMessage('Escribe al menos el nombre');
    Exit;
  end;

  // Para encriptar datos ** se pide la llave privada
  if chkCifrar.IsChecked and (Pos('**', N.Nota) > 0) and not FLlaveVerificada then
  begin
    PedirLlave(PEDIR_GUARDAR);
    Exit;
  end;

  // Los datos marcados con ** se guardan ya cifrados en Gmail
  if chkCifrar.IsChecked and (N.Nota <> '') then
    N.Nota := NotaParaGuardar(N.Nota);

  // ---- Editar un contacto que ya existe ----
  if (FEditando >= 0) and (FEditando <= High(FContactos)) then
  begin
    btnGuardar.Enabled := False;
    btnGuardar.Text := 'Guardando...';
    TTask.Run(
      procedure
      var
        Msg, NuevoEtag, Recurso: string;
        Idx: Integer;
      begin
        Idx := FEditando;
        Recurso := FContactos[Idx].Recurso;
        try
          NuevoEtag := ActualizarContactoEnGoogle(Recurso, N);
          TThread.Synchronize(nil,
            procedure
            begin
              if (Idx <= High(FContactos)) and (FContactos[Idx].Recurso = Recurso) then
              begin
                FContactos[Idx].Nombre := Trim(N.Nombre + ' ' + N.Apellido);
                FContactos[Idx].Nombres := N.Nombre;
                FContactos[Idx].Apellidos := N.Apellido;
                FContactos[Idx].Telefono := N.Telefono;
                FContactos[Idx].Correo := N.Correo;
                FContactos[Idx].Nota := N.Nota;
                FContactos[Idx].Etag := NuevoEtag;
              end;
              btnGuardar.Enabled := True;
              btnGuardar.Text := 'Guardar cambios';
              MostrarContactos;
              btnCancelarClick(nil);        // vuelve a la ficha ya actualizada
              ShowMessage('Cambios guardados en Google.');
            end);
        except
          on Ex: Exception do
          begin
            Msg := Ex.Message;
            TThread.Synchronize(nil,
              procedure
              begin
                btnGuardar.Enabled := True;
                btnGuardar.Text := 'Guardar cambios';
                ShowMessage('No se pudieron guardar los cambios:' + sLineBreak + Msg);
              end);
          end;
        end;
      end);
    Exit;
  end;

  if cmbEtiquetaNuevo.ItemIndex >= 1 then
    N.Etiqueta := FEtiquetas[cmbEtiquetaNuevo.ItemIndex - 1].Recurso
  else
    N.Etiqueta := '';

  btnGuardar.Enabled := False;
  btnGuardar.Text := 'Guardando...';

  TTask.Run(
    procedure
    var
      Msg, Recurso: string;
    begin
      try
        Recurso := CrearContactoEnGoogle(N);
        TThread.Synchronize(nil,
          procedure
          begin
            // Agregarlo a la lista local para verlo de inmediato
            C.Recurso := Recurso;
            C.Etag := '';
            C.Nombre := Trim(N.Nombre + ' ' + N.Apellido);
            C.Telefono := N.Telefono;
            C.Correo := N.Correo;
            C.Nota := N.Nota;
            if N.Etiqueta <> '' then
              C.Etiquetas := [N.Etiqueta]
            else
              C.Etiquetas := nil;
            FContactos := FContactos + [C];

            btnGuardar.Enabled := True;
            btnGuardar.Text := 'Guardar en Google';
            FLlaveVerificada := False;
            layNuevo.Visible := False;
            layApp.Visible := True;
            if Length(FEtiquetas) = 0 then
              btnCargarClick(nil)
            else
              MostrarContactos;
            ShowMessage('Contacto "' + C.Nombre + '" guardado en Google.');
          end);
      except
        on Ex: Exception do
        begin
          Msg := Ex.Message;
          TThread.Synchronize(nil,
            procedure
            begin
              btnGuardar.Enabled := True;
              btnGuardar.Text := 'Guardar en Google';
              if Pos('insufficient', LowerCase(Msg)) > 0 then
                ShowMessage('Google no dio permiso para editar contactos.' + sLineBreak +
                  'Quita el acceso en myaccount.google.com/permissions, cierra sesión' + sLineBreak +
                  'en la app y vuelve a entrar marcando la casilla de contactos.')
              else
                ShowMessage('No se pudo guardar el contacto:' + sLineBreak + Msg);
            end);
        end;
      end;
    end);
end;

{ ======================= Inicio de sesión con Google ======================= }

destructor TfrmMain.Destroy;
begin
  FLogin.Free;
  inherited;
end;

procedure TfrmMain.MostrarGoogle;
begin
  layLogin.Visible := False;
  layApp.Visible := False;
  layDetalle.Visible := False;
  layNuevo.Visible := False;
  layLlave.Visible := False;
  layRecuperar.Visible := False;
  layGoogle.Visible := True;
  btnGoogle.Enabled := True;
  lblGoogleEstado.Text := '';
  if CorreoGoogle <> '' then
    lblGoogleSub.Text := 'Cuenta: ' + CorreoGoogle + sLineBreak +
      'Solo escribe la contraseña de tu correo.';
end;

procedure TfrmMain.btnGoogleClick(Sender: TObject);
begin
  if Pos('PEGA_AQUI', GOOGLE_CLIENT_ID + GOOGLE_CLIENT_SECRET) > 0 then
  begin
    ShowMessage('Primero pega tu Client ID y Client Secret (App de escritorio) ' +
      'al inicio de uMain.pas (ver LEEME.txt).');
    Exit;
  end;
  btnGoogle.Enabled := False;
  lblGoogleEstado.Text := 'Se abrió la página de Google. Escribe la contraseña ' +
    'de tu correo y regresa a esta app.';
  try
    FLogin.Iniciar(GOOGLE_CLIENT_ID, GOOGLE_SCOPES, CorreoGoogle, AlRecibirCodigo);
  except
    on E: Exception do
    begin
      btnGoogle.Enabled := True;
      lblGoogleEstado.Text := E.Message;
    end;
  end;
end;

// Google regresó a la app con el código (o con un error)
procedure TfrmMain.AlRecibirCodigo(const Codigo, Error: string);
var
  Redirect, Verif, Cod: string;
begin
  Cod := Codigo;
  FLogin.Detener;
  if Error <> '' then
  begin
    btnGoogle.Enabled := True;
    if Error = 'access_denied' then
      lblGoogleEstado.Text := 'No diste permiso. Inténtalo de nuevo.'
    else
      lblGoogleEstado.Text := 'No se pudo iniciar sesión (' + Error + ').';
    Exit;
  end;

  {$IFDEF ANDROID}
  // Mientras el navegador está al frente, Android le quita la red a la app.
  // Se guarda el código y se termina en cuanto regreses a la app.
  if not FAppActiva then
  begin
    FCodigoPendiente := Cod;
    lblGoogleEstado.Text := 'Listo. Regresa a esta app para terminar.';
    Exit;
  end;
  {$ENDIF}

  lblGoogleEstado.Text := 'Conectando con tu cuenta de Google...';
  Redirect := FLogin.RedirectURI;
  Verif := FLogin.Verificador;

  TTask.Run(
    procedure
    var
      Http: THTTPClient;
      Form: TStringList;
      Resp: IHTTPResponse;
      Json: TJSONValue;
      Msg: string;
      Intento, Intento2: Integer;
    begin
      try
        Http := NuevoHttp;
        try
          // Cambiar el código por los tokens
          TThread.Queue(nil, procedure begin
            lblGoogleEstado.Text := 'Pidiendo permiso a Google (paso 1 de 2)...'; end);
          // En Android, mientras el navegador está al frente la app queda en
          // segundo plano y el teléfono puede bloquearle la red: se reintenta
          // varias veces hasta que regreses a la app.
          Resp := nil;
          for Intento := 1 to 8 do
          begin
            Form := TStringList.Create;
            try
              Form.Add('code=' + Cod);
              Form.Add('client_id=' + GOOGLE_CLIENT_ID);
              Form.Add('client_secret=' + GOOGLE_CLIENT_SECRET);
              Form.Add('redirect_uri=' + Redirect);
              Form.Add('grant_type=authorization_code');
              Form.Add('code_verifier=' + Verif);
              try
                Resp := Http.Post('https://oauth2.googleapis.com/token', Form);
                Break;                       // Google respondió
              except
                if Intento = 8 then
                  raise;
                Intento2 := Intento;
                TThread.Queue(nil, procedure begin
                  lblGoogleEstado.Text := Format('Sin conexión con Google, reintentando (%d de 8)... ' +
                    'Regresa a esta app.', [Intento2]); end);
                Sleep(3000);
              end;
            finally
              Form.Free;
            end;
          end;
          if Resp.StatusCode <> 200 then
            raise Exception.Create(Resp.ContentAsString(TEncoding.UTF8));
          Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
          try
            FAccessToken := JS(Json, 'access_token');
            if JS(Json, 'refresh_token') <> '' then
              FRefreshToken := JS(Json, 'refresh_token');
            FTokenExpira := IncSecond(Now, StrToIntDef(JS(Json, 'expires_in'), 3600) - 120);
          finally
            Json.Free;
          end;
          GuardarTokenGoogle;   // la próxima vez entra directo, sin abrir Google

          // Nombre y correo de la cuenta
          TThread.Queue(nil, procedure begin
            lblGoogleEstado.Text := 'Leyendo tu cuenta (paso 2 de 2)...'; end);
          Resp := Http.Get('https://openidconnect.googleapis.com/v1/userinfo', nil,
            [TNetHeader.Create('Authorization', 'Bearer ' + FAccessToken)]);
          if Resp.StatusCode = 200 then
          begin
            Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
            try
              FGoogleEmail := JS(Json, 'email');
              if FGoogleEmail <> '' then
                EscribirArchivo(ARCHIVO_CORREO, FGoogleEmail);
              FGoogleNombre := JS(Json, 'given_name');
              if FGoogleNombre = '' then
                FGoogleNombre := JS(Json, 'name');
            finally
              Json.Free;
            end;
          end;
        finally
          Http.Free;
        end;

        TThread.Synchronize(nil,
          procedure
          begin
            MostrarPantalla(False);   // pantalla "Mis contactos"
            btnCargarClick(nil);      // cargar los contactos de inmediato
          end);
      except
        on Ex: Exception do
        begin
          Msg := Ex.Message;
          TThread.Synchronize(nil,
            procedure
            begin
              btnGoogle.Enabled := True;
              lblGoogleEstado.Text := 'No se pudo iniciar sesión: ' + Msg;
            end);
        end;
      end;
    end);
end;

{ ======================= Cambiar la llave privada ======================= }

procedure TfrmMain.btnCambiarLlaveClick(Sender: TObject);
begin
  edtLlaveNueva.Text := '';
  edtLlaveConfirma.Text := '';
  edtPassApp.Text := '';
  lblLlaveEstado.Text := '';
  btnAplicarLlave.Enabled := True;
  layApp.Visible := False;
  layLlave.Visible := True;
  edtLlaveNueva.SetFocus;
end;

procedure TfrmMain.btnCancelarLlaveClick(Sender: TObject);
begin
  layLlave.Visible := False;
  layApp.Visible := True;
end;

procedure TfrmMain.btnAplicarLlaveClick(Sender: TObject);
var
  Nueva, NuevaLocal: string;
  K: TBytes;
begin
  Nueva := edtLlaveNueva.Text;
  NuevaLocal := Nueva;
  if Length(Nueva) < 6 then
  begin
    lblLlaveEstado.Text := 'La llave nueva debe tener al menos 6 caracteres.';
    Exit;
  end;
  if Nueva <> edtLlaveConfirma.Text then
  begin
    lblLlaveEstado.Text := 'Las dos llaves no coinciden.';
    Exit;
  end;

  // Confirmar que es el dueño: contraseña de la app
  if not ComprobarPassword(FUsuario, edtPassApp.Text, K) then
  begin
    lblLlaveEstado.Text := 'La contraseña de la app no es correcta.';
    Exit;
  end;
  if Length(FKEK) <> 16 then
    FKEK := K;

  btnAplicarLlave.Enabled := False;
  lblLlaveEstado.Text := 'Re-encriptando tus notas en Google...';

  TTask.Run(
    procedure
    var
      Http: THTTPClient;
      Vieja, NuevaAES: TBytes;
      i, n, Fallos: Integer;
      Plano, Recifrada, Msg: string;
      Info: TInfoNota;
    begin
      try
        Vieja := FClaveAES;
        // Misma derivación que la llave original (PBKDF2 con SAL_AES)
        NuevaAES := PBKDF2_SHA256(TEncoding.UTF8.GetBytes(NuevaLocal),
          TEncoding.UTF8.GetBytes('ContactosGmail|aes|v1'), ITERACIONES, 16);

        // Leer lo más reciente de Google antes de cambiar
        DescargarDeGoogle;

        n := 0;
        Fallos := 0;
        Http := NuevoHttp;
        try
          for i := 0 to High(FContactos) do
            if Pos('**', FContactos[i].Nota) > 0 then
            begin
              Info := Default(TInfoNota);
              Plano := ProcesarNota(FContactos[i].Nota, False, Vieja, Info);
              if Info.HuboFallos then
              begin
                Inc(Fallos);        // cifrado con otra llave: no se toca
                Continue;
              end;
              Info := Default(TInfoNota);
              Recifrada := ProcesarNota(Plano, True, NuevaAES, Info);
              if ActualizarNota(Http, i, Recifrada) then
                Inc(n)
              else
                Inc(Fallos);
            end;

          // Guardar la llave nueva (envuelta) para Windows y Android
          GuardarConfig(Http, ArmarConfig(Envolver(NuevaAES, FKEK),
            LineaConfig(CONFIG_PWD), LineaConfig(CONFIG_REC)));
          FClaveAES := NuevaAES;
        finally
          Http.Free;
        end;

        TThread.Synchronize(nil,
          procedure
          begin
            btnAplicarLlave.Enabled := True;
            layLlave.Visible := False;
            layApp.Visible := True;
            MostrarContactos;
            if Fallos = 0 then
              ShowMessage(Format('Llave privada cambiada. Se re-encriptaron %d notas.', [n]))
            else
              ShowMessage(Format('Llave cambiada. Re-encriptadas: %d. No se pudieron: %d.',
                [n, Fallos]));
          end);
      except
        on Ex: Exception do
        begin
          Msg := Ex.Message;
          TThread.Synchronize(nil,
            procedure
            begin
              btnAplicarLlave.Enabled := True;
              lblLlaveEstado.Text := 'No se pudo cambiar la llave: ' + Msg;
            end);
        end;
      end;
    end);
end;

{ ======================= Recuperar contraseña ======================= }

// Carpeta privada de la app (Android) o AppData\Roaming\ContactosSeguros (Windows)
function TfrmMain.RutaArchivo(const Nombre: string): string;
var
  Carpeta: string;
begin
  {$IFDEF ANDROID}
  Carpeta := System.IOUtils.TPath.GetDocumentsPath;
  {$ELSE}
  Carpeta := System.IOUtils.TPath.Combine(System.IOUtils.TPath.GetHomePath, 'ContactosSeguros');
  {$ENDIF}
  ForceDirectories(Carpeta);
  Result := System.IOUtils.TPath.Combine(Carpeta, Nombre);
end;

function TfrmMain.LeerArchivo(const Nombre: string): string;
begin
  Result := '';
  try
    if TFile.Exists(RutaArchivo(Nombre)) then
      Result := Trim(TFile.ReadAllText(RutaArchivo(Nombre)));
  except
    Result := '';
  end;
end;

procedure TfrmMain.EscribirArchivo(const Nombre, Texto: string);
begin
  try
    TFile.WriteAllText(RutaArchivo(Nombre), Texto);
  except
    // sin permiso de escritura: no se guarda
  end;
end;

// Correo para ir directo a la cuenta de Google
function TfrmMain.CorreoGoogle: string;
begin
  Result := LeerArchivo(ARCHIVO_CORREO);
  if Result = '' then
    Result := GOOGLE_CORREO;
end;

// Revisa usuario + contraseña. Si es correcta devuelve la KEK (la llave que
// abre la llave AES). Usa la contraseña nueva si se recuperó en este equipo.
function TfrmMain.ComprobarPassword(const Usuario, Pass: string; out KEK: TBytes): Boolean;
var
  Cred: TBytes;
  Acceso: TArray<string>;
  Huella: string;
  Nuevo: Boolean;
begin
  Result := False;
  KEK := nil;
  try
    Acceso := LeerArchivo(ARCHIVO_ACCESO).Split(['|']);
    Nuevo := Length(Acceso) = 3;
    if Nuevo then
      Huella := Acceso[1]
    else
      Huella := HUELLA_USUARIO;

    Cred := TEncoding.UTF8.GetBytes(LowerCase(Trim(Usuario)) + #0 + Pass);
    if not IgualesSeguro(PBKDF2_SHA256(Cred, TEncoding.UTF8.GetBytes(SAL_LOGIN), ITERACIONES, 32),
                         HexABytes(Huella)) then
      Exit;

    KEK := PBKDF2_SHA256(Cred, TEncoding.UTF8.GetBytes(SAL_KEK), ITERACIONES, 16);
    if Nuevo then
      KEK := DesenvolverClave(KEK, Acceso[2]);   // la KEK de siempre, guardada con la contraseña nueva
    Result := Length(KEK) = 16;
  except
    Result := False;
  end;
end;

// Busca en la nota de configuración la línea que empieza con Prefijo
function TfrmMain.LineaConfig(const Prefijo: string): string;
var
  Linea: string;
begin
  Result := '';
  for Linea in StringReplace(FConfigNota, #13, '', [rfReplaceAll]).Split([#10]) do
    if Linea.Trim.StartsWith(Prefijo) then
      Exit(Linea.Trim.Substring(Length(Prefijo)).Trim);
end;

function TfrmMain.ArmarConfig(const Envuelta, Pwd, Rec: string): string;
begin
  Result := CONFIG_PREFIJO + Envuelta;
  if Pwd <> '' then
    Result := Result + #10 + CONFIG_PWD + Pwd;
  if Rec <> '' then
    Result := Result + #10 + CONFIG_REC + Rec;
end;

// Crea un código nuevo tipo ABCD-EFGH-JKLM-NPQR y devuelve lo que se guarda:
// huella del código | KEK cifrada con el código
function TfrmMain.CrearRecuperacion(out Codigo: string): string;
var
  i: Integer;
  Limpio: string;
begin
  Limpio := '';
  for i := 1 to 16 do
    Limpio := Limpio + LETRAS_CODIGO[Random(Length(LETRAS_CODIGO)) + 1];
  Codigo := Copy(Limpio, 1, 4) + '-' + Copy(Limpio, 5, 4) + '-' +
            Copy(Limpio, 9, 4) + '-' + Copy(Limpio, 13, 4);
  Result :=
    BytesToHex(PBKDF2_SHA256(TEncoding.UTF8.GetBytes(Limpio),
      TEncoding.UTF8.GetBytes(SAL_REC), ITERACIONES, 32)) + '|' +
    Envolver(FKEK, PBKDF2_SHA256(TEncoding.UTF8.GetBytes(Limpio),
      TEncoding.UTF8.GetBytes(SAL_REC_KEK), ITERACIONES, 16));
end;

// Se llama después de entrar a Google (en segundo plano).
// Copia entre este equipo y Gmail la contraseña nueva y el código de
// recuperación, así Windows y Android quedan iguales.
procedure TfrmMain.SincronizarSeguridad(Http: THTTPClient);
var
  PwdLocal, PwdNube, RecLocal, RecNube, Codigo: string;
  Cambio: Boolean;

  function Tiempo(const S: string): Int64;
  begin
    Result := StrToInt64Def(Copy(S, 1, Pos('|', S) - 1), 0);
  end;

begin
  Cambio := False;

  // Contraseña: gana la más reciente
  PwdLocal := LeerArchivo(ARCHIVO_ACCESO);
  PwdNube := LineaConfig(CONFIG_PWD);
  if Tiempo(PwdNube) > Tiempo(PwdLocal) then
    EscribirArchivo(ARCHIVO_ACCESO, PwdNube)
  else if Tiempo(PwdLocal) > Tiempo(PwdNube) then
  begin
    PwdNube := PwdLocal;
    Cambio := True;
  end;

  // Código de recuperación: uno solo para todos los equipos
  RecLocal := LeerArchivo(ARCHIVO_RECUPERA);
  RecNube := LineaConfig(CONFIG_REC);
  if RecNube <> '' then
  begin
    if RecNube <> RecLocal then
      EscribirArchivo(ARCHIVO_RECUPERA, RecNube);
  end
  else
  begin
    if RecLocal = '' then
    begin
      RecLocal := CrearRecuperacion(Codigo);
      EscribirArchivo(ARCHIVO_RECUPERA, RecLocal);
      FCodigoNuevo := Codigo;          // se muestra al terminar de cargar
    end;
    RecNube := RecLocal;
    Cambio := True;
  end;

  if Cambio then
    GuardarConfig(Http, ArmarConfig(LineaConfig(CONFIG_PREFIJO), PwdNube, RecNube));
end;

procedure TfrmMain.btnOlvideClick(Sender: TObject);
begin
  edtUsuarioRec.Text := Trim(edtUsuario.Text);
  edtCodigoRec.Text := '';
  edtPassNueva.Text := '';
  edtPassConfirma.Text := '';
  lblRecEstado.Text := '';
  layLogin.Visible := False;
  layRecuperar.Visible := True;
  if edtUsuarioRec.Text = '' then
    edtUsuarioRec.SetFocus
  else
    edtCodigoRec.SetFocus;
end;

procedure TfrmMain.btnCancelarRecClick(Sender: TObject);
begin
  layRecuperar.Visible := False;
  layLogin.Visible := True;
end;

procedure TfrmMain.btnRecuperarClick(Sender: TObject);
var
  Rec: TArray<string>;
  Codigo, Huella: string;
  KEK, Cred: TBytes;
  Ok: Boolean;
begin
  if Now < FBloqueadoHasta then
    Exit;
  if Trim(edtUsuarioRec.Text) = '' then
  begin
    lblRecEstado.Text := 'Escribe tu usuario.';
    Exit;
  end;
  if Length(edtPassNueva.Text) < 3 then
  begin
    lblRecEstado.Text := 'La contraseña nueva debe tener al menos 3 caracteres.';
    Exit;
  end;
  if edtPassNueva.Text <> edtPassConfirma.Text then
  begin
    lblRecEstado.Text := 'Las dos contraseñas no coinciden.';
    Exit;
  end;

  Rec := LeerArchivo(ARCHIVO_RECUPERA).Split(['|']);
  if Length(Rec) <> 2 then
  begin
    lblRecEstado.Text := 'Este equipo todavía no tiene código de recuperación. ' +
      'Se crea la primera vez que entras y conectas tu cuenta de Google.';
    Exit;
  end;

  // El código se acepta con o sin guiones, en mayúsculas o minúsculas
  Codigo := UpperCase(StringReplace(StringReplace(Trim(edtCodigoRec.Text), '-', '',
    [rfReplaceAll]), ' ', '', [rfReplaceAll]));

  Ok := False;
  KEK := nil;
  try
    if IgualesSeguro(PBKDF2_SHA256(TEncoding.UTF8.GetBytes(Codigo),
         TEncoding.UTF8.GetBytes(SAL_REC), ITERACIONES, 32), HexABytes(Rec[0])) then
    begin
      KEK := DesenvolverClave(PBKDF2_SHA256(TEncoding.UTF8.GetBytes(Codigo),
        TEncoding.UTF8.GetBytes(SAL_REC_KEK), ITERACIONES, 16), Rec[1]);
      Ok := Length(KEK) = 16;
    end;
  except
    Ok := False;
  end;

  if not Ok then
  begin
    Inc(FIntentos);
    if FIntentos >= MAX_INTENTOS then
    begin
      FBloqueadoHasta := IncSecond(Now, SEGUNDOS_BLOQUEO);
      btnEntrar.Enabled := False;
      btnHuella.Enabled := False;
      btnRecuperar.Enabled := False;
      tmrBloqueo.Enabled := True;
      tmrBloqueoTimer(nil);
    end
    else
      lblRecEstado.Text := Format('Código incorrecto. Te quedan %d intentos.',
        [MAX_INTENTOS - FIntentos]);
    Exit;
  end;

  // Código correcto: guardar la contraseña nueva (la KEK no cambia, así que
  // las notas y la huella siguen funcionando)
  Cred := TEncoding.UTF8.GetBytes(LowerCase(Trim(edtUsuarioRec.Text)) + #0 + edtPassNueva.Text);
  Huella := BytesToHex(PBKDF2_SHA256(Cred, TEncoding.UTF8.GetBytes(SAL_LOGIN), ITERACIONES, 32));
  EscribirArchivo(ARCHIVO_ACCESO,
    IntToStr(DateTimeToUnix(Now)) + '|' + Huella + '|' +
    Envolver(KEK, PBKDF2_SHA256(Cred, TEncoding.UTF8.GetBytes(SAL_KEK), ITERACIONES, 16)));

  FIntentos := 0;
  edtPassNueva.Text := '';
  edtPassConfirma.Text := '';
  edtCodigoRec.Text := '';
  edtUsuario.Text := Trim(edtUsuarioRec.Text);
  btnCancelarRecClick(nil);
  lblErrorLogin.Text := '';
  ShowMessage('Listo. Tu contraseña se cambió. Entra con la contraseña nueva.' + sLineBreak +
    'Al conectar Google se copia también a tus otros equipos.');
end;

// Crea otro código de recuperación (el anterior deja de servir)
procedure TfrmMain.btnNuevoCodigoClick(Sender: TObject);
begin
  if (Length(FKEK) <> 16) or ((FAccessToken = '') and (FRefreshToken = '')) then
  begin
    ShowMessage('Primero conecta tu cuenta de Google.');
    Exit;
  end;
  btnNuevoCodigo.Enabled := False;
  TTask.Run(
    procedure
    var
      Http: THTTPClient;
      Codigo, Rec, Msg: string;
    begin
      try
        Http := NuevoHttp;
        try
          Rec := CrearRecuperacion(Codigo);
          GuardarConfig(Http, ArmarConfig(LineaConfig(CONFIG_PREFIJO),
            LineaConfig(CONFIG_PWD), Rec));
          EscribirArchivo(ARCHIVO_RECUPERA, Rec);
        finally
          Http.Free;
        end;
        TThread.Synchronize(nil,
          procedure
          begin
            btnNuevoCodigo.Enabled := True;
            MostrarCuenta;
            ShowMessage('Tu nuevo código de recuperación es:' + sLineBreak + sLineBreak +
              Codigo + sLineBreak + sLineBreak +
              'Anótalo. El código anterior ya no sirve.');
          end);
      except
        on Ex: Exception do
        begin
          Msg := Ex.Message;
          TThread.Synchronize(nil,
            procedure
            begin
              btnNuevoCodigo.Enabled := True;
              ShowMessage('No se pudo crear el código: ' + Msg);
            end);
        end;
      end;
    end);
end;

{ ======================= Llave privada para ver o encriptar ======================= }

// Muestra la ventanita que pide la llave privada (o la huella en Android)
procedure TfrmMain.PedirLlave(Accion: Integer);
begin
  FPedirAccion := Accion;
  FIntentosLlave := 0;
  edtPedirLlave.Text := '';
  chkVerLlave.IsChecked := False;
  lblPedirError.Text := '';
  case Accion of
    PEDIR_MOSTRAR: lblPedirSub.Text := 'Escribe la llave privada para ver los datos protegidos.';
    PEDIR_EDITAR:  lblPedirSub.Text := 'Escribe la llave privada para editar este contacto protegido.';
  else
    lblPedirSub.Text := 'Escribe la llave privada para encriptar los datos ** de la nota.';
  end;
  recPedir.Visible := True;
  recPedir.BringToFront;
  edtPedirLlave.SetFocus;
end;

// La llave es correcta si da la misma llave AES que está en uso
function TfrmMain.LlaveCorrecta(const Texto: string): Boolean;
begin
  Result := (Length(FClaveAES) = 16) and (Texto <> '') and
    IgualesSeguro(PBKDF2_SHA256(TEncoding.UTF8.GetBytes(Texto),
      TEncoding.UTF8.GetBytes(SAL_AES), ITERACIONES, 16), FClaveAES);
end;

procedure TfrmMain.LlaveAceptada;
begin
  recPedir.Visible := False;
  edtPedirLlave.Text := '';
  case FPedirAccion of
    PEDIR_MOSTRAR:
      begin
        FMostrarCifrado := False;
        MostrarDetalle;
      end;
    PEDIR_EDITAR:
      begin
        FLlaveVerificada := True;
        AbrirEditar;
      end;
    PEDIR_GUARDAR:
      begin
        FLlaveVerificada := True;
        btnGuardarClick(nil);
      end;
  end;
end;

procedure TfrmMain.btnPedirOKClick(Sender: TObject);
begin
  if LlaveCorrecta(edtPedirLlave.Text) then
    LlaveAceptada
  else
  begin
    Inc(FIntentosLlave);
    edtPedirLlave.Text := '';
    if FIntentosLlave >= MAX_INTENTOS then
    begin
      recPedir.Visible := False;
      ShowMessage('Llave privada incorrecta 3 veces. Inténtalo más tarde.');
    end
    else
      lblPedirError.Text := Format('Llave incorrecta. Te quedan %d intentos.',
        [MAX_INTENTOS - FIntentosLlave]);
  end;
end;

procedure TfrmMain.btnPedirCancelarClick(Sender: TObject);
begin
  recPedir.Visible := False;
  edtPedirLlave.Text := '';
end;

procedure TfrmMain.btnPedirHuellaClick(Sender: TObject);
begin
  {$IFDEF ANDROID}
  FHuellaParaLlave := True;
  try
    FBiometria.Authenticate;
  except
    on E: Exception do
    begin
      FHuellaParaLlave := False;
      lblPedirError.Text := 'No se pudo usar la huella.';
    end;
  end;
  {$ENDIF}
end;

procedure TfrmMain.edtPedirLlaveKeyDown(Sender: TObject; var Key: Word; var KeyChar: Char; Shift: TShiftState);
begin
  if Key = vkReturn then
  begin
    Key := 0;
    btnPedirOKClick(nil);
  end;
end;

{ ======================= Editar contacto ======================= }

procedure TfrmMain.btnEditarDetClick(Sender: TObject);
begin
  if (FActual < 0) or (FActual > High(FContactos)) then
    Exit;
  FLlaveVerificada := False;
  if TieneProtegidos(FContactos[FActual]) then
    PedirLlave(PEDIR_EDITAR)        // contacto protegido: primero la llave
  else
    AbrirEditar;
end;

// Abre el formulario con los datos del contacto (la nota ya descifrada)
procedure TfrmMain.AbrirEditar;
var
  C: TContacto;
  Info: TInfoNota;
begin
  C := FContactos[FActual];
  FEditando := FActual;
  lblTituloNuevo.Text := 'Editar contacto';
  btnGuardar.Text := 'Guardar cambios';
  lblEtiquetaNuevo.Visible := False;
  cmbEtiquetaNuevo.Visible := False;

  if (C.Nombres = '') and (C.Apellidos = '') then
    edtNombre.Text := C.Nombre
  else
    edtNombre.Text := C.Nombres;
  edtApellido.Text := C.Apellidos;
  edtTelefono.Text := C.Telefono;
  edtCorreo.Text := C.Correo;
  Info := Default(TInfoNota);
  memNota.Text := ProcesarNota(C.Nota, False, FClaveAES, Info);
  chkCifrar.IsChecked := True;

  layDetalle.Visible := False;
  layNuevo.Visible := True;
  edtNombre.SetFocus;
end;

// Cambia nombre, teléfono, correo y nota del contacto en Google.
// Devuelve el etag nuevo.
function TfrmMain.ActualizarContactoEnGoogle(const Recurso: string; const N: TNuevoContacto): string;
var
  Http: THTTPClient;
  Resp: IHTTPResponse;
  Cuerpo, Obj: TJSONObject;
  Datos: TStringStream;
  Json: TJSONValue;
  Cabecera: TNetHeaders;
  Etag: string;
begin
  Http := NuevoHttp;
  try
    Cabecera := [TNetHeader.Create('Authorization', 'Bearer ' + ObtenerToken(Http)),
                 TNetHeader.Create('Content-Type', 'application/json; charset=utf-8')];

    // 1) Versión actual del contacto (Google la pide para no pisar cambios)
    Resp := Http.Get('https://people.googleapis.com/v1/' + Recurso + '?personFields=names',
      nil, Cabecera);
    if Resp.StatusCode <> 200 then
      raise Exception.Create('Leer contacto: ' + Resp.ContentAsString(TEncoding.UTF8));
    Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
    try
      Etag := JS(Json, 'etag');
    finally
      Json.Free;
    end;

    // 2) Datos nuevos
    Cuerpo := TJSONObject.Create;
    try
      Cuerpo.AddPair('etag', Etag);
      Obj := TJSONObject.Create;
      Obj.AddPair('givenName', N.Nombre);
      Obj.AddPair('familyName', N.Apellido);
      Cuerpo.AddPair('names', TJSONArray.Create(Obj));
      if N.Telefono <> '' then
      begin
        Obj := TJSONObject.Create;
        Obj.AddPair('value', N.Telefono);
        Cuerpo.AddPair('phoneNumbers', TJSONArray.Create(Obj));
      end;
      if N.Correo <> '' then
      begin
        Obj := TJSONObject.Create;
        Obj.AddPair('value', N.Correo);
        Cuerpo.AddPair('emailAddresses', TJSONArray.Create(Obj));
      end;
      if N.Nota <> '' then
      begin
        Obj := TJSONObject.Create;
        Obj.AddPair('value', N.Nota);
        Obj.AddPair('contentType', 'TEXT_PLAIN');
        Cuerpo.AddPair('biographies', TJSONArray.Create(Obj));
      end;
      Datos := TStringStream.Create(Cuerpo.ToJSON, TEncoding.UTF8);
    finally
      Cuerpo.Free;
    end;

    try
      Resp := Http.Patch('https://people.googleapis.com/v1/' + Recurso +
        ':updateContact?updatePersonFields=names,phoneNumbers,emailAddresses,biographies',
        Datos, nil, Cabecera);
    finally
      Datos.Free;
    end;
    if Resp.StatusCode <> 200 then
      raise Exception.Create('Editar contacto: ' + Resp.ContentAsString(TEncoding.UTF8));

    Json := TJSONObject.ParseJSONValue(Resp.ContentAsString(TEncoding.UTF8));
    try
      Result := JS(Json, 'etag');
    finally
      Json.Free;
    end;
  finally
    Http.Free;
  end;
end;

{ ======================= Ver / ocultar contraseña ======================= }
// En Android el "ojito" del TEdit no siempre aparece; esta casilla funciona
// igual en Windows y en Android.

procedure TfrmMain.chkVerPassChange(Sender: TObject);
begin
  edtLlave.Password := not chkVerPass.IsChecked;
end;

procedure TfrmMain.chkVerLlaveChange(Sender: TObject);
begin
  edtPedirLlave.Password := not chkVerLlave.IsChecked;
end;

{ ======================= App al frente / en segundo plano ======================= }

function TfrmMain.AppEvento(AAppEvent: TApplicationEvent; AContext: TObject): Boolean;
var
  Cod: string;
begin
  Result := True;
  case AAppEvent of
    TApplicationEvent.BecameActive:
      begin
        FAppActiva := True;
        // Si Google ya mandó el código mientras estabas en el navegador,
        // ahora que la app tiene red se termina de iniciar sesión
        if FCodigoPendiente <> '' then
        begin
          Cod := FCodigoPendiente;
          FCodigoPendiente := '';
          TThread.ForceQueue(nil,
            procedure
            begin
              AlRecibirCodigo(Cod, '');
            end, 300);
        end;
      end;
    TApplicationEvent.WillBecomeInactive,
    TApplicationEvent.EnteredBackground:
      FAppActiva := False;
  end;
end;

{$IFDEF ANDROID}
// La huella no se pudo usar: se muestra el motivo en lugar de no decir nada
procedure TfrmMain.BiometriaFallo(Sender: TObject; const FailReason: TBiometricFailReason; const ResultMessage: string);
var
  Motivo: string;
begin
  Motivo := ResultMessage;
  TThread.Queue(nil,
    procedure
    begin
      if Motivo = '' then
        Motivo := 'cancelada o no reconocida';
      if FHuellaParaLlave then
      begin
        FHuellaParaLlave := False;
        lblPedirError.Text := 'Huella: ' + Motivo;
      end
      else
        lblErrorLogin.Text := 'La huella no funcionó (' + Motivo + '). ' +
          'Toca "Entrar con huella" otra vez o usa tu contraseña.';
    end);
end;
{$ENDIF}

{ ======================= Sesión de Google guardada ======================= }
// El refresh token se guarda cifrado con AES-128 usando la KEK (que solo se
// obtiene con tu contraseña o tu huella). Así, al entrar a la app, los
// contactos se cargan directo, sin abrir la página de Google cada vez.

procedure TfrmMain.GuardarTokenGoogle;
var
  IV: TBytes;
  i: Integer;
  B64: TBase64Encoding;
begin
  if (FRefreshToken = '') or (Length(FKEK) <> 16) then
    Exit;
  SetLength(IV, 16);
  for i := 0 to 15 do
    IV[i] := Random(256);
  B64 := Base64SinSaltos;
  try
    EscribirArchivo(ARCHIVO_TOKEN, B64.EncodeBytesToString(
      IV + AESEncryptCBC(TEncoding.UTF8.GetBytes(FRefreshToken), FKEK, IV)));
  finally
    B64.Free;
  end;
end;

procedure TfrmMain.EntrarConGoogleGuardado;
var
  Texto: string;
  Todo: TBytes;
  B64: TBase64Encoding;
begin
  Texto := LeerArchivo(ARCHIVO_TOKEN);
  if (Texto <> '') and (Length(FKEK) = 16) then
  try
    B64 := Base64SinSaltos;
    try
      Todo := B64.DecodeStringToBytes(Texto);
    finally
      B64.Free;
    end;
    FRefreshToken := TEncoding.UTF8.GetString(
      AESDecryptCBC(Copy(Todo, 16, Length(Todo) - 16), FKEK, Copy(Todo, 0, 16)));
    FAccessToken := '';
    FTokenExpira := 0;
    FGoogleEmail := LeerArchivo(ARCHIVO_CORREO);
    MostrarPantalla(False);      // directo a "Mis contactos"
    btnCargarClick(nil);         // carga los contactos con la sesión guardada
    Exit;
  except
    FRefreshToken := '';         // archivo dañado: pedir Google otra vez
  end;
  MostrarGoogle;
end;

end.
