unit uGoogleAuth;

{ Inicio de sesión con Google (OAuth 2.0 para apps instaladas)
  - Abre la página oficial de Google en el navegador: ahí el usuario escribe
    su correo y su contraseña (la app nunca la ve).
  - Google regresa a  http://127.0.0.1:PUERTO  donde esta app escucha con un
    servidor local (Indy) y recibe el "código de autorización".
  - Usa PKCE (code_verifier / code_challenge S256) como pide Google.
  Funciona igual en Windows y en Android. }

interface

uses
  System.SysUtils, System.Classes, System.NetEncoding,
  IdBaseComponent, IdComponent, IdContext, IdCustomTCPServer,
  IdCustomHTTPServer, IdHTTPServer;

type
  TCodigoRecibido = reference to procedure(const Codigo, Error: string);

  TGoogleLogin = class
  private
    FServidor: TIdHTTPServer;
    FPuerto: Integer;
    FEstado: string;
    FVerificador: string;
    FAlRecibir: TCodigoRecibido;
    procedure ServidorGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
      AResponseInfo: TIdHTTPResponseInfo);
    function GetRedirectURI: string;
  public
    constructor Create;
    destructor Destroy; override;
    // Arranca el servidor local y abre el navegador con la página de Google
    procedure Iniciar(const ClientID, Scopes, Correo: string; AlRecibir: TCodigoRecibido);
    procedure Detener;
    property Verificador: string read FVerificador;
    property RedirectURI: string read GetRedirectURI;
  end;

function AbrirNavegador(const URL: string): Boolean;
function Base64Url(const B: TBytes): string;
function TextoAleatorio(Largo: Integer): string;

implementation

uses
  uSeguridad
  {$IFDEF MSWINDOWS}, Winapi.Windows, Winapi.ShellAPI{$ENDIF}
  {$IFDEF ANDROID}, Androidapi.JNI.GraphicsContentViewText, Androidapi.JNI.Net,
  Androidapi.Helpers{$ENDIF};

const
  PUERTO_INICIAL = 53682;
  CARACTERES = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';

function TextoAleatorio(Largo: Integer): string;
var
  i: Integer;
begin
  SetLength(Result, Largo);
  for i := 1 to Largo do
    Result[i] := CARACTERES[Random(Length(CARACTERES)) + 1];
end;

function Base64Url(const B: TBytes): string;
var
  E: TBase64Encoding;
begin
  E := TBase64Encoding.Create(0);
  try
    Result := E.EncodeBytesToString(B);
  finally
    E.Free;
  end;
  Result := StringReplace(Result, '=', '', [rfReplaceAll]);
  Result := Result.Replace('+', '-').Replace('/', '_');
end;

function AbrirNavegador(const URL: string): Boolean;
{$IFDEF ANDROID}
var
  Intent: JIntent;
{$ENDIF}
begin
  Result := True;
  {$IFDEF MSWINDOWS}
  ShellExecute(0, 'open', PChar(URL), nil, nil, SW_SHOWNORMAL);
  {$ENDIF}
  {$IFDEF ANDROID}
  Intent := TJIntent.Create;
  Intent.setAction(TJIntent.JavaClass.ACTION_VIEW);
  Intent.setData(TJnet_Uri.JavaClass.parse(StringToJString(URL)));
  TAndroidHelper.Activity.startActivity(Intent);
  {$ENDIF}
end;

{ TGoogleLogin }

constructor TGoogleLogin.Create;
begin
  inherited Create;
  FServidor := TIdHTTPServer.Create(nil);
  FServidor.OnCommandGet := ServidorGet;
end;

destructor TGoogleLogin.Destroy;
begin
  Detener;
  FServidor.Free;
  inherited;
end;

function TGoogleLogin.GetRedirectURI: string;
begin
  Result := 'http://127.0.0.1:' + IntToStr(FPuerto);
end;

procedure TGoogleLogin.Iniciar(const ClientID, Scopes, Correo: string; AlRecibir: TCodigoRecibido);
var
  Intento: Integer;
  URL: string;
begin
  Detener;
  FAlRecibir := AlRecibir;
  FEstado := TextoAleatorio(24);
  FVerificador := TextoAleatorio(64);

  // Escuchar en 127.0.0.1 (si el puerto está ocupado se prueba el siguiente)
  for Intento := 0 to 9 do
  begin
    FPuerto := PUERTO_INICIAL + Intento;
    try
      FServidor.Bindings.Clear;
      with FServidor.Bindings.Add do
      begin
        IP := '127.0.0.1';
        Port := FPuerto;
      end;
      FServidor.DefaultPort := FPuerto;
      FServidor.Active := True;
      Break;
    except
      FServidor.Active := False;
      if Intento = 9 then
        raise Exception.Create('No se pudo abrir un puerto local para recibir la respuesta de Google');
    end;
  end;

  URL := 'https://accounts.google.com/o/oauth2/v2/auth' +
    '?client_id=' + TNetEncoding.URL.Encode(ClientID) +
    '&redirect_uri=' + TNetEncoding.URL.Encode(RedirectURI) +
    '&response_type=code' +
    '&scope=' + TNetEncoding.URL.Encode(Scopes) +
    '&code_challenge=' + Base64Url(SHA256(TEncoding.ASCII.GetBytes(FVerificador))) +
    '&code_challenge_method=S256' +
    '&state=' + FEstado +
    '&access_type=offline' +
    '&prompt=consent';   // así Google da el refresh token (se guarda y no se vuelve a pedir)

  // Ir directo a la cuenta: Google solo pide la contraseña de ese correo
  // (sin la pantalla de "Elige una cuenta")
  if Correo <> '' then
    URL := URL + '&login_hint=' + TNetEncoding.URL.Encode(Correo);

  AbrirNavegador(URL);
end;

procedure TGoogleLogin.Detener;
begin
  if (FServidor <> nil) and FServidor.Active then
  try
    FServidor.Active := False;
  except
  end;
end;

procedure TGoogleLogin.ServidorGet(AContext: TIdContext;
  ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
var
  Codigo, Error, Estado: string;
  Aviso: TCodigoRecibido;
begin
  Codigo := ARequestInfo.Params.Values['code'];
  Error := ARequestInfo.Params.Values['error'];
  Estado := ARequestInfo.Params.Values['state'];

  if (Codigo = '') and (Error = '') then
  begin
    AResponseInfo.ResponseNo := 404;   // p. ej. /favicon.ico
    Exit;
  end;

  if Estado <> FEstado then
  begin
    Codigo := '';
    Error := 'estado_invalido';
  end;

  AResponseInfo.ContentType := 'text/html';
  AResponseInfo.CharSet := 'utf-8';
  if Error = '' then
    AResponseInfo.ContentText :=
      '<html><body style="font-family:sans-serif;text-align:center;padding-top:60px;' +
      'background:#0E0E10;color:#F2F2F2"><h2>Listo</h2>' +
      '<p>Regresa ahora a la app <b>Contactos seguros</b> para terminar.</p></body></html>'
  else
    AResponseInfo.ContentText :=
      '<html><body style="font-family:sans-serif;text-align:center;padding-top:60px;' +
      'background:#0E0E10;color:#F2F2F2"><h2>No se pudo iniciar sesi&oacute;n</h2>' +
      '<p>Regresa a la app e int&eacute;ntalo de nuevo.</p></body></html>';

  // Avisar a la app en el hilo principal
  Aviso := FAlRecibir;
  if Assigned(Aviso) then
    TThread.Queue(nil,
      procedure
      begin
        Aviso(Codigo, Error);
      end);
end;

end.
