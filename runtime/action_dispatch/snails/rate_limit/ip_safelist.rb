# Safelisted addresses for `ActionDispatch::RateLimit`: declaration,
# parsing, and matching for exact addresses and CIDR ranges. Parsing
# and matching live in `IpAddress`, shared with `RemoteIp` and
# `IpBlocklist`, so a safelisted range means exactly what a blocked
# range means.
module ActionDispatch
  module RateLimit
    module IpSafelist
      RANGES = []

      # Declare one safelisted address or CIDR range. Declarations are
      # validated here, at boot wiring time, so a typo fails immediately
      # instead of quietly never matching.
      #
      # @param address [String] an exact address or CIDR range to exempt
      # @return [void]
      # @raise [ArgumentError] the address or prefix is invalid
      def self.add(address)
        range = IpAddress.parse_range(IpAddress.normalize_ip(address))
        if range.nil?
          raise ArgumentError, "ActionDispatch::RateLimit.safelist_ip entry #{address.inspect} is not an IP address or CIDR range"
        end

        RANGES << range
      end

      # Whether an address falls in any declared range.
      def self.safelisted?(ip_text)
        text = IpAddress.normalize_ip(ip_text)
        return false if text.empty?

        RANGES.each do |range|
          return true if IpAddress.range_matches?(range, text)
        end
        false
      end
    end
  end
end
