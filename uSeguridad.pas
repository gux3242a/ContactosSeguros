unit uSeguridad;

{ SHA-256, HMAC-SHA256 y PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 8018).
  Implementación propia, sin librerías externas: funciona igual
  en Windows y en Android.

  Se usa para:
   - Verificar la llave privada del login sin guardarla en el código
     (solo se guarda su huella PBKDF2).
   - Derivar la llave AES de 128 bits a partir de la llave privada. }

{$IFDEF FPC}{$MODE DELPHI}{$ENDIF}
{$Q-}{$R-}   // la aritmética de SHA-256 depende del desbordamiento de 32 bits

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

function SHA256(const Data: TBytes): TBytes;
function HMAC_SHA256(const Key, Data: TBytes): TBytes;
function PBKDF2_SHA256(const Password, Salt: TBytes; Iterations, KeyLen: Integer): TBytes;

function BytesToHex(const B: TBytes): string;
function IgualesSeguro(const A, B: TBytes): Boolean;   // comparación en tiempo constante

implementation

const
  K: array[0..63] of Cardinal = (
    $428a2f98, $71374491, $b5c0fbcf, $e9b5dba5, $3956c25b, $59f111f1, $923f82a4, $ab1c5ed5,
    $d807aa98, $12835b01, $243185be, $550c7dc3, $72be5d74, $80deb1fe, $9bdc06a7, $c19bf174,
    $e49b69c1, $efbe4786, $0fc19dc6, $240ca1cc, $2de92c6f, $4a7484aa, $5cb0a9dc, $76f988da,
    $983e5152, $a831c66d, $b00327c8, $bf597fc7, $c6e00bf3, $d5a79147, $06ca6351, $14292967,
    $27b70a85, $2e1b2138, $4d2c6dfc, $53380d13, $650a7354, $766a0abb, $81c2c92e, $92722c85,
    $a2bfe8a1, $a81a664b, $c24b8b70, $c76c51a3, $d192e819, $d6990624, $f40e3585, $106aa070,
    $19a4c116, $1e376c08, $2748774c, $34b0bcb5, $391c0cb3, $4ed8aa4a, $5b9cca4f, $682e6ff3,
    $748f82ee, $78a5636f, $84c87814, $8cc70208, $90befffa, $a4506ceb, $bef9a3f7, $c67178f2);

function ROR32(x: Cardinal; n: Integer): Cardinal; inline;
begin
  Result := (x shr n) or (x shl (32 - n));
end;

function SHA256(const Data: TBytes): TBytes;
var
  H: array[0..7] of Cardinal;
  W: array[0..63] of Cardinal;
  Msg: TBytes;
  MsgLen, BitLenLo, BitLenHi: UInt64;
  NewLen, Blk, i: Integer;
  a, b, c, d, e, f, g, hh, s0, s1, ch, maj, t1, t2: Cardinal;
begin
  H[0] := $6a09e667; H[1] := $bb67ae85; H[2] := $3c6ef372; H[3] := $a54ff53a;
  H[4] := $510e527f; H[5] := $9b05688c; H[6] := $1f83d9ab; H[7] := $5be0cd19;

  // Relleno: 0x80, ceros y la longitud en bits (64 bits, big-endian)
  MsgLen := Length(Data);
  NewLen := ((Length(Data) + 8) div 64 + 1) * 64;
  SetLength(Msg, NewLen);
  for i := 0 to NewLen - 1 do
    Msg[i] := 0;
  for i := 0 to Length(Data) - 1 do
    Msg[i] := Data[i];
  Msg[Length(Data)] := $80;
  BitLenLo := MsgLen * 8;
  BitLenHi := BitLenLo;   // sin usar: mensajes < 2^61 bytes
  for i := 0 to 7 do
    Msg[NewLen - 1 - i] := Byte(BitLenLo shr (8 * i));

  for Blk := 0 to (NewLen div 64) - 1 do
  begin
    for i := 0 to 15 do
      W[i] := (Cardinal(Msg[Blk * 64 + i * 4]) shl 24) or
              (Cardinal(Msg[Blk * 64 + i * 4 + 1]) shl 16) or
              (Cardinal(Msg[Blk * 64 + i * 4 + 2]) shl 8) or
               Cardinal(Msg[Blk * 64 + i * 4 + 3]);
    for i := 16 to 63 do
    begin
      s0 := ROR32(W[i - 15], 7) xor ROR32(W[i - 15], 18) xor (W[i - 15] shr 3);
      s1 := ROR32(W[i - 2], 17) xor ROR32(W[i - 2], 19) xor (W[i - 2] shr 10);
      W[i] := W[i - 16] + s0 + W[i - 7] + s1;
    end;

    a := H[0]; b := H[1]; c := H[2]; d := H[3];
    e := H[4]; f := H[5]; g := H[6]; hh := H[7];

    for i := 0 to 63 do
    begin
      s1 := ROR32(e, 6) xor ROR32(e, 11) xor ROR32(e, 25);
      ch := (e and f) xor ((not e) and g);
      t1 := hh + s1 + ch + K[i] + W[i];
      s0 := ROR32(a, 2) xor ROR32(a, 13) xor ROR32(a, 22);
      maj := (a and b) xor (a and c) xor (b and c);
      t2 := s0 + maj;
      hh := g; g := f; f := e;
      e := d + t1;
      d := c; c := b; b := a;
      a := t1 + t2;
    end;

    H[0] := H[0] + a; H[1] := H[1] + b; H[2] := H[2] + c; H[3] := H[3] + d;
    H[4] := H[4] + e; H[5] := H[5] + f; H[6] := H[6] + g; H[7] := H[7] + hh;
  end;

  SetLength(Result, 32);
  for i := 0 to 7 do
  begin
    Result[i * 4]     := Byte(H[i] shr 24);
    Result[i * 4 + 1] := Byte(H[i] shr 16);
    Result[i * 4 + 2] := Byte(H[i] shr 8);
    Result[i * 4 + 3] := Byte(H[i]);
  end;
  if BitLenHi = 0 then ;   // evita aviso de variable sin usar
end;

function Concat2(const A, B: TBytes): TBytes;
var
  i: Integer;
begin
  SetLength(Result, Length(A) + Length(B));
  for i := 0 to Length(A) - 1 do
    Result[i] := A[i];
  for i := 0 to Length(B) - 1 do
    Result[Length(A) + i] := B[i];
end;

function HMAC_SHA256(const Key, Data: TBytes): TBytes;
var
  K0, IPad, OPad: TBytes;
  i: Integer;
begin
  if Length(Key) > 64 then
    K0 := SHA256(Key)
  else
    K0 := Copy(Key, 0, Length(Key));
  SetLength(IPad, 64);
  SetLength(OPad, 64);
  for i := 0 to 63 do
  begin
    if i < Length(K0) then
    begin
      IPad[i] := K0[i] xor $36;
      OPad[i] := K0[i] xor $5C;
    end
    else
    begin
      IPad[i] := $36;
      OPad[i] := $5C;
    end;
  end;
  Result := SHA256(Concat2(OPad, SHA256(Concat2(IPad, Data))));
end;

function PBKDF2_SHA256(const Password, Salt: TBytes; Iterations, KeyLen: Integer): TBytes;
var
  BlockNum, Pos, i, j: Integer;
  U, T, SaltBlk: TBytes;
begin
  SetLength(Result, KeyLen);
  Pos := 0;
  BlockNum := 1;
  while Pos < KeyLen do
  begin
    SetLength(SaltBlk, 4);
    SaltBlk[0] := Byte(BlockNum shr 24);
    SaltBlk[1] := Byte(BlockNum shr 16);
    SaltBlk[2] := Byte(BlockNum shr 8);
    SaltBlk[3] := Byte(BlockNum);
    U := HMAC_SHA256(Password, Concat2(Salt, SaltBlk));
    T := Copy(U, 0, Length(U));
    for i := 2 to Iterations do
    begin
      U := HMAC_SHA256(Password, U);
      for j := 0 to 31 do
        T[j] := T[j] xor U[j];
    end;
    for j := 0 to 31 do
      if Pos + j < KeyLen then
        Result[Pos + j] := T[j];
    Inc(Pos, 32);
    Inc(BlockNum);
  end;
end;

function BytesToHex(const B: TBytes): string;
const
  Dig: array[0..15] of Char = ('0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f');
var
  i: Integer;
begin
  Result := '';
  for i := 0 to Length(B) - 1 do
    Result := Result + Dig[B[i] shr 4] + Dig[B[i] and $0F];
end;

function IgualesSeguro(const A, B: TBytes): Boolean;
var
  i: Integer;
  Dif: Byte;
begin
  if Length(A) <> Length(B) then
    Exit(False);
  Dif := 0;
  for i := 0 to Length(A) - 1 do
    Dif := Dif or (A[i] xor B[i]);
  Result := Dif = 0;
end;

end.
