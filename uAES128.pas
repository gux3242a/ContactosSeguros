unit uAES128;

{ AES de 128 bits (FIPS-197) en modo CBC con relleno PKCS#7.
  Implementación propia, sin librerías externas: funciona igual
  en Windows y en Android.

  Clave: 16 bytes.  IV: 16 bytes.  }

{$IFDEF FPC}{$MODE DELPHI}{$ENDIF}

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TAESBlock = array[0..15] of Byte;

function AESEncryptCBC(const Data, Key, IV: TBytes): TBytes;
function AESDecryptCBC(const Data, Key, IV: TBytes): TBytes;

// Cifra / descifra un solo bloque de 16 bytes (para pruebas)
procedure AESEncryptBlock(var Block: TAESBlock; const Key: TBytes);
procedure AESDecryptBlock(var Block: TAESBlock; const Key: TBytes);

implementation

const
  SBox: array[0..255] of Byte = (
    $63,$7C,$77,$7B,$F2,$6B,$6F,$C5,$30,$01,$67,$2B,$FE,$D7,$AB,$76,
    $CA,$82,$C9,$7D,$FA,$59,$47,$F0,$AD,$D4,$A2,$AF,$9C,$A4,$72,$C0,
    $B7,$FD,$93,$26,$36,$3F,$F7,$CC,$34,$A5,$E5,$F1,$71,$D8,$31,$15,
    $04,$C7,$23,$C3,$18,$96,$05,$9A,$07,$12,$80,$E2,$EB,$27,$B2,$75,
    $09,$83,$2C,$1A,$1B,$6E,$5A,$A0,$52,$3B,$D6,$B3,$29,$E3,$2F,$84,
    $53,$D1,$00,$ED,$20,$FC,$B1,$5B,$6A,$CB,$BE,$39,$4A,$4C,$58,$CF,
    $D0,$EF,$AA,$FB,$43,$4D,$33,$85,$45,$F9,$02,$7F,$50,$3C,$9F,$A8,
    $51,$A3,$40,$8F,$92,$9D,$38,$F5,$BC,$B6,$DA,$21,$10,$FF,$F3,$D2,
    $CD,$0C,$13,$EC,$5F,$97,$44,$17,$C4,$A7,$7E,$3D,$64,$5D,$19,$73,
    $60,$81,$4F,$DC,$22,$2A,$90,$88,$46,$EE,$B8,$14,$DE,$5E,$0B,$DB,
    $E0,$32,$3A,$0A,$49,$06,$24,$5C,$C2,$D3,$AC,$62,$91,$95,$E4,$79,
    $E7,$C8,$37,$6D,$8D,$D5,$4E,$A9,$6C,$56,$F4,$EA,$65,$7A,$AE,$08,
    $BA,$78,$25,$2E,$1C,$A6,$B4,$C6,$E8,$DD,$74,$1F,$4B,$BD,$8B,$8A,
    $70,$3E,$B5,$66,$48,$03,$F6,$0E,$61,$35,$57,$B9,$86,$C1,$1D,$9E,
    $E1,$F8,$98,$11,$69,$D9,$8E,$94,$9B,$1E,$87,$E9,$CE,$55,$28,$DF,
    $8C,$A1,$89,$0D,$BF,$E6,$42,$68,$41,$99,$2D,$0F,$B0,$54,$BB,$16);

  Rcon: array[1..10] of Byte = ($01,$02,$04,$08,$10,$20,$40,$80,$1B,$36);

var
  InvSBox: array[0..255] of Byte;

type
  TRoundKeys = array[0..175] of Byte;   // 11 claves de ronda x 16 bytes

function XTime(b: Byte): Byte;
begin
  if (b and $80) <> 0 then
    Result := Byte((b shl 1) xor $1B)
  else
    Result := Byte(b shl 1);
end;

function GMul(a, b: Byte): Byte;
var
  p: Byte;
  i: Integer;
begin
  p := 0;
  for i := 0 to 7 do
  begin
    if (b and 1) <> 0 then
      p := p xor a;
    a := XTime(a);
    b := b shr 1;
  end;
  Result := p;
end;

procedure ExpandKey(const Key: TBytes; out RK: TRoundKeys);
var
  i, r: Integer;
  t: array[0..3] of Byte;
  tmp: Byte;
begin
  if Length(Key) <> 16 then
    raise Exception.Create('La clave AES-128 debe tener 16 bytes');

  for i := 0 to 15 do
    RK[i] := Key[i];

  r := 1;
  i := 16;
  while i < 176 do
  begin
    t[0] := RK[i - 4];
    t[1] := RK[i - 3];
    t[2] := RK[i - 2];
    t[3] := RK[i - 1];
    if (i mod 16) = 0 then
    begin
      // RotWord + SubWord + Rcon
      tmp := t[0];
      t[0] := SBox[t[1]] xor Rcon[r];
      t[1] := SBox[t[2]];
      t[2] := SBox[t[3]];
      t[3] := SBox[tmp];
      Inc(r);
    end;
    RK[i]     := RK[i - 16] xor t[0];
    RK[i + 1] := RK[i - 15] xor t[1];
    RK[i + 2] := RK[i - 14] xor t[2];
    RK[i + 3] := RK[i - 13] xor t[3];
    Inc(i, 4);
  end;
end;

procedure AddRoundKey(var S: TAESBlock; const RK: TRoundKeys; Round: Integer);
var
  i: Integer;
begin
  for i := 0 to 15 do
    S[i] := S[i] xor RK[Round * 16 + i];
end;

procedure SubBytes(var S: TAESBlock);
var
  i: Integer;
begin
  for i := 0 to 15 do
    S[i] := SBox[S[i]];
end;

procedure InvSubBytes(var S: TAESBlock);
var
  i: Integer;
begin
  for i := 0 to 15 do
    S[i] := InvSBox[S[i]];
end;

// El estado se guarda por columnas: S[c*4 + r]
procedure ShiftRows(var S: TAESBlock);
var
  T: TAESBlock;
  r, c: Integer;
begin
  T := S;
  for r := 1 to 3 do
    for c := 0 to 3 do
      S[c * 4 + r] := T[((c + r) mod 4) * 4 + r];
end;

procedure InvShiftRows(var S: TAESBlock);
var
  T: TAESBlock;
  r, c: Integer;
begin
  T := S;
  for r := 1 to 3 do
    for c := 0 to 3 do
      S[((c + r) mod 4) * 4 + r] := T[c * 4 + r];
end;

procedure MixColumns(var S: TAESBlock);
var
  c: Integer;
  a0, a1, a2, a3: Byte;
begin
  for c := 0 to 3 do
  begin
    a0 := S[c * 4];
    a1 := S[c * 4 + 1];
    a2 := S[c * 4 + 2];
    a3 := S[c * 4 + 3];
    S[c * 4]     := GMul(a0, 2) xor GMul(a1, 3) xor a2 xor a3;
    S[c * 4 + 1] := a0 xor GMul(a1, 2) xor GMul(a2, 3) xor a3;
    S[c * 4 + 2] := a0 xor a1 xor GMul(a2, 2) xor GMul(a3, 3);
    S[c * 4 + 3] := GMul(a0, 3) xor a1 xor a2 xor GMul(a3, 2);
  end;
end;

procedure InvMixColumns(var S: TAESBlock);
var
  c: Integer;
  a0, a1, a2, a3: Byte;
begin
  for c := 0 to 3 do
  begin
    a0 := S[c * 4];
    a1 := S[c * 4 + 1];
    a2 := S[c * 4 + 2];
    a3 := S[c * 4 + 3];
    S[c * 4]     := GMul(a0, 14) xor GMul(a1, 11) xor GMul(a2, 13) xor GMul(a3, 9);
    S[c * 4 + 1] := GMul(a0, 9) xor GMul(a1, 14) xor GMul(a2, 11) xor GMul(a3, 13);
    S[c * 4 + 2] := GMul(a0, 13) xor GMul(a1, 9) xor GMul(a2, 14) xor GMul(a3, 11);
    S[c * 4 + 3] := GMul(a0, 11) xor GMul(a1, 13) xor GMul(a2, 9) xor GMul(a3, 14);
  end;
end;

procedure EncryptWithKeys(var S: TAESBlock; const RK: TRoundKeys);
var
  Round: Integer;
begin
  AddRoundKey(S, RK, 0);
  for Round := 1 to 9 do
  begin
    SubBytes(S);
    ShiftRows(S);
    MixColumns(S);
    AddRoundKey(S, RK, Round);
  end;
  SubBytes(S);
  ShiftRows(S);
  AddRoundKey(S, RK, 10);
end;

procedure DecryptWithKeys(var S: TAESBlock; const RK: TRoundKeys);
var
  Round: Integer;
begin
  AddRoundKey(S, RK, 10);
  for Round := 9 downto 1 do
  begin
    InvShiftRows(S);
    InvSubBytes(S);
    AddRoundKey(S, RK, Round);
    InvMixColumns(S);
  end;
  InvShiftRows(S);
  InvSubBytes(S);
  AddRoundKey(S, RK, 0);
end;

procedure AESEncryptBlock(var Block: TAESBlock; const Key: TBytes);
var
  RK: TRoundKeys;
begin
  ExpandKey(Key, RK);
  EncryptWithKeys(Block, RK);
end;

procedure AESDecryptBlock(var Block: TAESBlock; const Key: TBytes);
var
  RK: TRoundKeys;
begin
  ExpandKey(Key, RK);
  DecryptWithKeys(Block, RK);
end;

function AESEncryptCBC(const Data, Key, IV: TBytes): TBytes;
var
  RK: TRoundKeys;
  Padded: TBytes;
  Prev, B: TAESBlock;
  PadLen, n, Blk, i: Integer;
begin
  if Length(IV) <> 16 then
    raise Exception.Create('El IV debe tener 16 bytes');
  ExpandKey(Key, RK);

  // Relleno PKCS#7: siempre se agrega de 1 a 16 bytes
  PadLen := 16 - (Length(Data) mod 16);
  n := Length(Data) + PadLen;
  SetLength(Padded, n);
  for i := 0 to Length(Data) - 1 do
    Padded[i] := Data[i];
  for i := Length(Data) to n - 1 do
    Padded[i] := Byte(PadLen);

  SetLength(Result, n);
  for i := 0 to 15 do
    Prev[i] := IV[i];

  for Blk := 0 to (n div 16) - 1 do
  begin
    for i := 0 to 15 do
      B[i] := Padded[Blk * 16 + i] xor Prev[i];
    EncryptWithKeys(B, RK);
    for i := 0 to 15 do
      Result[Blk * 16 + i] := B[i];
    Prev := B;
  end;
end;

function AESDecryptCBC(const Data, Key, IV: TBytes): TBytes;
var
  RK: TRoundKeys;
  Prev, B, C: TAESBlock;
  n, Blk, i, PadLen: Integer;
begin
  n := Length(Data);
  if (n = 0) or ((n mod 16) <> 0) then
    raise Exception.Create('Datos cifrados inválidos');
  if Length(IV) <> 16 then
    raise Exception.Create('El IV debe tener 16 bytes');
  ExpandKey(Key, RK);

  SetLength(Result, n);
  for i := 0 to 15 do
    Prev[i] := IV[i];

  for Blk := 0 to (n div 16) - 1 do
  begin
    for i := 0 to 15 do
      C[i] := Data[Blk * 16 + i];
    B := C;
    DecryptWithKeys(B, RK);
    for i := 0 to 15 do
      Result[Blk * 16 + i] := B[i] xor Prev[i];
    Prev := C;
  end;

  // Quitar relleno PKCS#7
  PadLen := Result[n - 1];
  if (PadLen < 1) or (PadLen > 16) then
    raise Exception.Create('Relleno inválido (¿clave incorrecta?)');
  for i := n - PadLen to n - 1 do
    if Result[i] <> PadLen then
      raise Exception.Create('Relleno inválido (¿clave incorrecta?)');
  SetLength(Result, n - PadLen);
end;

procedure BuildInvSBox;
var
  i: Integer;
begin
  for i := 0 to 255 do
    InvSBox[SBox[i]] := Byte(i);
end;

initialization
  BuildInvSBox;

end.
