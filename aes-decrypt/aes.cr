key = File.read("key.txt")
iv = File.read("iv.txt")

TABLES = File.read_lines("tables.txt")
  .skip(2).reject(&.empty?)
  .map(&.split('\t').map(&.to_u32(16)))
  .transpose

S_BOX     = TABLES[1]
INV_S_BOX = TABLES[2].map(&.to_u128)
MULT_09   = TABLES[5]
MULT_0B   = TABLES[6]
MULT_0D   = TABLES[7]
MULT_0E   = TABLES[8]

R_CON = [0x01_u8, 0x02_u8, 0x04_u8, 0x08_u8, 0x10_u8, 0x20_u8, 0x40_u8, 0x80_u8, 0x1b_u8, 0x36_u8]

def g(w : UInt32, round : Int32) : UInt32
  v0 = S_BOX[(w >> 24) & 0xFF]
  v1 = (S_BOX[(w >> 16) & 0xFF] ^ R_CON[round]) << 24
  v2 = S_BOX[(w >> 8) & 0xFF] << 16
  v3 = S_BOX[w & 0xFF] << 8

  v1 | v2 | v3 | v0
end

def generate_round_keys(key : UInt128) : Array(UInt128)
  round_keys = Array(UInt128).new(11, 0_u128)

  round_keys[0] = key

  (1..10).each do |i|
    p = round_keys[i - 1]
    w0 = ((p >> 96) & 0xFFFFFFFF).to_u32
    w1 = ((p >> 64) & 0xFFFFFFFF).to_u32
    w2 = ((p >> 32) & 0xFFFFFFFF).to_u32
    w3 = (p & 0xFFFFFFFF).to_u32

    e0 = w0 ^ g(w3, i - 1)
    e1 = e0 ^ w1
    e2 = e1 ^ w2
    e3 = e2 ^ w3

    round_keys[i] = ((e0.to_u128 << 96) | (e1.to_u128 << 64) | (e2.to_u128 << 32) | e3.to_u128)
  end

  round_keys
end

def perform_key_addition(block : UInt128, key : UInt128) : UInt128
  block ^ key
end

def perform_inv_mix_column(block : UInt128) : UInt128
  inverse = 0_u128

  (0...4).each do |i|
    c0 = ((block >> (i * 32 + 24)) & 0xFF).to_u32
    c1 = ((block >> (i * 32 + 16)) & 0xFF).to_u32
    c2 = ((block >> (i * 32 + 8)) & 0xFF).to_u32
    c3 = ((block >> i * 32) & 0xFF).to_u32

    b0 = (MULT_0E[c0] ^ MULT_0B[c1] ^ MULT_0D[c2] ^ MULT_09[c3]).to_u32 << 24
    b1 = (MULT_09[c0] ^ MULT_0E[c1] ^ MULT_0B[c2] ^ MULT_0D[c3]).to_u32 << 16
    b2 = (MULT_0D[c0] ^ MULT_09[c1] ^ MULT_0E[c2] ^ MULT_0B[c3]).to_u32 << 8
    b3 = (MULT_0B[c0] ^ MULT_0D[c1] ^ MULT_09[c2] ^ MULT_0E[c3]).to_u32

    inverse |= ((b0 | b1 | b2 | b3)).to_u128 << i * 32
  end

  inverse
end

def perform_inv_shift_rows(block : UInt128) : UInt128
  b0 = (block >> 120) & 0xFF
  b1 = (block >> 112) & 0xFF
  b2 = (block >> 104) & 0xFF
  b3 = (block >> 96) & 0xFF
  b4 = (block >> 88) & 0xFF
  b5 = (block >> 80) & 0xFF
  b6 = (block >> 72) & 0xFF
  b7 = (block >> 64) & 0xFF
  b8 = (block >> 56) & 0xFF
  b9 = (block >> 48) & 0xFF
  b10 = (block >> 40) & 0xFF
  b11 = (block >> 32) & 0xFF
  b12 = (block >> 24) & 0xFF
  b13 = (block >> 16) & 0xFF
  b14 = (block >> 8) & 0xFF
  b15 = block & 0xFF

  (b0 << 120) | (b13 << 112) | (b10 << 104) | (b7 << 96) |
    (b4 << 88) | (b1 << 80) | (b14 << 72) | (b11 << 64) |
    (b8 << 56) | (b5 << 48) | (b2 << 40) | (b15 << 32) |
    (b12 << 24) | (b9 << 16) | (b6 << 8) | b3
end

def perform_inv_s_box(block : UInt128) : UInt128
  inverse = 0_u128

  (0..16).each do |i|
    inverse |= INV_S_BOX[(block >> (i * 8)) & 0xFF] << (i * 8)
  end

  inverse
end

def decrypt_block(block : UInt128, keys : Array(UInt128)) : UInt128
  d = perform_key_addition(block, keys[0])
  d = perform_inv_shift_rows(d)
  d = perform_inv_s_box(d)

  (1..9).each do |i|
    d = perform_key_addition(d, keys[i])
    d = perform_inv_mix_column(d)
    d = perform_inv_shift_rows(d)
    d = perform_inv_s_box(d)
  end

  perform_key_addition(d, keys[10])
end

def remove_padding(blocks : Array(UInt128)) : Array(UInt128)
  unless blocks.last == 0x10101010101010101010101010101010_u128
    blocks.delete_at(blocks.size - 1)
  else
    padding = blocks.last & 0xFF
    blocks[blocks.size - 1] = blocks.last >> padding * 8
  end

  blocks
end

def decrypt(cipher : Bytes, key : UInt128, iv : UInt128)
  round_keys = generate_round_keys(key).reverse

  prev = iv

  decrypted = cipher.each_slice(16).map { |bytes|
    block = bytes.reduce(0_u128) { |acc, byte| (acc << 8) | byte.to_u128 }

    d = (decrypt_block(block, round_keys) ^ prev)
    prev = d ^ block
    d
  }.to_a

  remove_padding(decrypted)
end

File.open("cipher.jpg", "r+b") do |io|
  buffer = Bytes.new(15_000_000)
  bytes_read = io.read(buffer)
  buffer = buffer[0, bytes_read]

  decrypted = decrypt(buffer, key.to_u128(16), iv.to_u128(16))

  File.open("solution.jpg", "w+b") do |io|
    bytes = decrypted.map { |b| (0..15).map { |i| ((b >> (120 - 8 * i)) & 0xFF).to_u8 } }.flatten

    ptr = (bytes.to_unsafe.as(UInt8*)).to_slice(bytes.size * sizeof(UInt8))
    io.write(ptr)
  end
end
