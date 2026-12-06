{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.gnunet-rs;
in
{
  options.services.gnunet-rs = {
    enable = lib.mkEnableOption "the native Rust GNUnet node";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "GNUnet Rust prefix containing the packaged gnunet-node systemd unit.";
    };
    bootstrapDataDirectory = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Data directory containing a hellos subdirectory of trusted GNUnet
        HELLO URLs. By default the node uses the data directory in the package.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.gnunet = { };
    users.users.gnunet = {
      isSystemUser = true;
      group = "gnunet";
    };

    environment.systemPackages = [ cfg.package ];
    systemd.packages = [ cfg.package ];
    systemd.services.gnunet-node = {
      wantedBy = [ "multi-user.target" ];
      environment = lib.mkIf (cfg.bootstrapDataDirectory != null) {
        # Environment= expands systemd specifiers even in quoted values.
        GNUNET_BOOTSTRAP_DATA = lib.replaceStrings [ "%" ] [ "%%" ] "${cfg.bootstrapDataDirectory}";
      };
    };
  };
}
