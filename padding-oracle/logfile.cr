relevant_logs = File.read_lines("logfile-clean-short")
  .select(&.ends_with?("200 -"))
  .each_slice(16)
  .flat_map(&.last)
  .map { |l|
    result = l.match(/(?<message>[a-fA-F0-9]+)\/iv\/(?<iv>[a-fA-F0-9]+)/).not_nil!
    {message: result["message"], iv: result["iv"]}
  }
  .to_a

message_blocks = relevant_logs.each.with_index.map { |l, i|
  message = l[:message]

  if i == 0
    l[:iv].to_u128(16) ^ 0x10101010101010101010101010101010_u128
  elsif message.size == 64
    message[32..].to_u128(16)
  else
    message.to_u128(16)
  end
}.to_a.reverse

key_stream = relevant_logs.map { |l|
  message = l[:message]

  if message.size == 64
    message[0...32].to_u128(16) ^ 0x10101010101010101010101010101010_u128
  else
    l[:iv].to_u128(16)
  end
}.reverse.rotate(1)

decrypted = message_blocks.zip(key_stream).map { |m, k|
  d = m ^ k

  (0...16).map { |i|
    ((d >> ((15 - i) * 8)) & 0xFF)
  }.select { |c| c >= 0x20 && c <= 0x7e }.map(&.chr).join
}.rotate(-1).join

File.write("solution-logfile.txt", decrypted)
