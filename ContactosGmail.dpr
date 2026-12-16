program ContactosGmail;

uses
  System.StartUpCopy,
  FMX.Forms,
  uAES128 in 'uAES128.pas',
  uSeguridad in 'uSeguridad.pas',
  uGoogleAuth in 'uGoogleAuth.pas',
  uMain in 'uMain.pas' {frmMain};

{$R *.res}

begin
  Application.Initialize;
  Application.CreateForm(TfrmMain, frmMain);
  Application.Run;
end.
