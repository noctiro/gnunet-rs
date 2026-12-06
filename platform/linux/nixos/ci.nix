{
  nixpkgs ? <nixpkgs>,
  rustOverlay ? <rust-overlay>,
}:
let
  pkgs = import nixpkgs { overlays = [ (import rustOverlay) ]; };
in
import ./test.nix { inherit pkgs; }
