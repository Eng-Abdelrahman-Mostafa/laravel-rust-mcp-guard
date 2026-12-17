//! The `#[mcp::tool]` attribute of `laravel-rust-mcp-guard`. Use it through the `mcp` crate.

#![forbid(unsafe_code)]

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{Expr, ExprLit, FnArg, Ident, ItemFn, Lit, LitStr, Meta, Token, Type};

struct Options {
    name: Option<LitStr>,
    server: Option<LitStr>,
    title: Option<LitStr>,
    description: Option<LitStr>,
    group: Option<LitStr>,
    toolset: Vec<LitStr>,
    permissions: Vec<LitStr>,
    categories: Vec<LitStr>,
    approval: Option<LitStr>,
    rate_limit: Option<Expr>,
    read_only: bool,
    writes: bool,
    dangerous: bool,
    destructive: Option<bool>,
    idempotent: Option<bool>,
    open_world: Option<bool>,
    register: bool,
}

impl Parse for Options {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut options = Self {
            name: None,
            server: None,
            title: None,
            description: None,
            group: None,
            toolset: Vec::new(),
            permissions: Vec::new(),
            categories: Vec::new(),
            approval: None,
            rate_limit: None,
            read_only: false,
            writes: false,
            dangerous: false,
            destructive: None,
            idempotent: None,
            open_world: None,
            register: true,
        };
        let metas = Punctuated::<Meta, Token![,]>::parse_terminated(input)?;
        for meta in metas {
            let key = meta
                .path()
                .get_ident()
                .ok_or_else(|| syn::Error::new_spanned(meta.path(), "expected an option name"))?
                .to_string();
            match (&meta, key.as_str()) {
                (Meta::Path(_), "read_only") => options.read_only = true,
                (Meta::Path(_), "writes") => options.writes = true,
                (Meta::Path(_), "dangerous") => options.dangerous = true,
                (Meta::Path(_), "destructive") => options.destructive = Some(true),
                (Meta::Path(_), "idempotent") => options.idempotent = Some(true),
                (Meta::Path(_), "open_world") => options.open_world = Some(true),
                (Meta::Path(_), "core") => {
                    options.toolset.push(LitStr::new("core", Span::call_site()))
                }
                (Meta::NameValue(pair), _) => {
                    let value = &pair.value;
                    match key.as_str() {
                        "name" => options.name = Some(string(value)?),
                        "server" => options.server = Some(string(value)?),
                        "title" => options.title = Some(string(value)?),
                        "description" => options.description = Some(string(value)?),
                        "group" => options.group = Some(string(value)?),
                        "toolset" => options.toolset.extend(strings(value)?),
                        "permission" | "permissions" => options.permissions.extend(strings(value)?),
                        "category" | "categories" => options.categories.extend(strings(value)?),
                        "approval" => options.approval = Some(string(value)?),
                        "rate_limit" => options.rate_limit = Some(value.clone()),
                        "destructive" => options.destructive = Some(boolean(value)?),
                        "idempotent" => options.idempotent = Some(boolean(value)?),
                        "open_world" => options.open_world = Some(boolean(value)?),
                        "register" => options.register = boolean(value)?,
                        _ => {
                            return Err(syn::Error::new_spanned(
                                &pair.path,
                                format!("unknown option `{key}`"),
                            ));
                        }
                    }
                }
                _ => {
                    return Err(syn::Error::new_spanned(
                        &meta,
                        format!("unknown option `{key}`"),
                    ));
                }
            }
        }
        Ok(options)
    }
}

fn string(value: &Expr) -> syn::Result<LitStr> {
    match value {
        Expr::Lit(ExprLit {
            lit: Lit::Str(text),
            ..
        }) => Ok(text.clone()),
        other => Err(syn::Error::new_spanned(other, "expected a string")),
    }
}

fn strings(value: &Expr) -> syn::Result<Vec<LitStr>> {
    match value {
        Expr::Array(array) => array.elems.iter().map(string).collect(),
        other => Ok(vec![string(other)?]),
    }
}

fn boolean(value: &Expr) -> syn::Result<bool> {
    match value {
        Expr::Lit(ExprLit {
            lit: Lit::Bool(flag),
            ..
        }) => Ok(flag.value),
        other => Err(syn::Error::new_spanned(other, "expected true or false")),
    }
}

fn is_context(ty: &Type) -> bool {
    match ty {
        Type::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "ToolContext"),
        Type::Reference(reference) => is_context(&reference.elem),
        _ => false,
    }
}

fn doc_text(function: &ItemFn) -> String {
    let lines: Vec<String> = function
        .attrs
        .iter()
        .filter(|attribute| attribute.path().is_ident("doc"))
        .filter_map(|attribute| match &attribute.meta {
            Meta::NameValue(pair) => match &pair.value {
                Expr::Lit(ExprLit {
                    lit: Lit::Str(text),
                    ..
                }) => Some(text.value().trim().to_owned()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    let mut paragraphs: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in lines {
        if line.is_empty() {
            if !current.is_empty() {
                paragraphs.push(std::mem::take(&mut current));
            }
        } else {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(&line);
        }
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    paragraphs.join("\n\n")
}

fn expand(options: Options, function: ItemFn) -> syn::Result<TokenStream2> {
    if function.sig.asyncness.is_none() {
        return Err(syn::Error::new_spanned(
            function.sig.fn_token,
            "an MCP tool must be an `async fn`",
        ));
    }
    let ident = &function.sig.ident;
    let visibility = &function.vis;
    let builder = format_ident!("{}_tool", ident);
    let builder_hidden = format_ident!("__mcp_register_{}", ident);
    let name = options
        .name
        .clone()
        .unwrap_or_else(|| LitStr::new(&ident.to_string(), ident.span()));
    let server = options
        .server
        .clone()
        .unwrap_or_else(|| LitStr::new("default", Span::call_site()));
    let description = match &options.description {
        Some(description) => description.value(),
        None => doc_text(&function),
    };

    let inputs: Vec<&FnArg> = function.sig.inputs.iter().collect();
    let mut types = Vec::new();
    for input in &inputs {
        match input {
            FnArg::Typed(pattern) => types.push((*pattern.ty).clone()),
            FnArg::Receiver(receiver) => {
                return Err(syn::Error::new_spanned(
                    receiver,
                    "an MCP tool can't take `self`",
                ));
            }
        }
    }
    let handler = match types.as_slice() {
        [] => quote! { |_context: ::mcp::ToolContext, _arguments: ()| #ident() },
        [only] if is_context(only) => {
            quote! { |context: ::mcp::ToolContext, _arguments: ()| #ident(context) }
        }
        [only] => quote! { |_context: ::mcp::ToolContext, arguments: #only| #ident(arguments) },
        [first, second] if is_context(first) => {
            quote! { |context: ::mcp::ToolContext, arguments: #second| #ident(context, arguments) }
        }
        _ => {
            return Err(syn::Error::new_spanned(
                &function.sig.inputs,
                "an MCP tool takes `(ctx: ToolContext, args: Args)`, `(ctx: ToolContext)`, `(args: Args)` or nothing",
            ));
        }
    };

    let mut chain = Vec::new();
    if !description.is_empty() {
        chain.push(quote! { .description(#description) });
    }
    if let Some(title) = &options.title {
        chain.push(quote! { .title(#title) });
    }
    if let Some(group) = &options.group {
        chain.push(quote! { .group(#group) });
    }
    for toolset in &options.toolset {
        chain.push(quote! { .toolset(#toolset) });
    }
    for permission in &options.permissions {
        chain.push(quote! { .permission(#permission) });
    }
    for category in &options.categories {
        let value = category.value();
        let variant = match value.as_str() {
            "destructive" => "Destructive",
            "money" => "Money",
            "bulk" => "Bulk",
            "messaging" => "Messaging",
            "access" => "Access",
            "external" => "External",
            _ => {
                return Err(syn::Error::new_spanned(
                    category,
                    "a category is one of destructive, money, bulk, messaging, access, external",
                ));
            }
        };
        let variant = Ident::new(variant, category.span());
        chain.push(quote! { .category(::mcp::Category::#variant) });
    }
    if options.read_only && options.writes {
        return Err(syn::Error::new(
            Span::call_site(),
            "a tool is `read_only` or `writes`, not both",
        ));
    }
    if options.read_only {
        chain.push(quote! { .read_only() });
    }
    if options.writes {
        chain.push(quote! { .writes() });
    }
    if options.dangerous {
        chain.push(quote! { .dangerous() });
    }
    if let Some(approval) = &options.approval {
        let variant = match approval.value().as_str() {
            "always" => "Always",
            "never" => "Never",
            "policy" => "Policy",
            _ => {
                return Err(syn::Error::new_spanned(
                    approval,
                    "approval is \"always\", \"never\" or \"policy\"",
                ));
            }
        };
        let variant = Ident::new(variant, approval.span());
        chain.push(quote! { .approval(::mcp::ApprovalRule::#variant) });
    }
    if let Some(limit) = &options.rate_limit {
        chain.push(quote! { .rate_limit(#limit) });
    }
    if let Some(flag) = options.destructive {
        chain.push(quote! { .destructive(#flag) });
    }
    if let Some(flag) = options.idempotent {
        chain.push(quote! { .idempotent(#flag) });
    }
    if let Some(flag) = options.open_world {
        chain.push(quote! { .open_world(#flag) });
    }

    let doc = format!("The MCP tool `{}` built from [`{ident}`].", name.value());
    let registration = if options.register {
        quote! {
            #[doc(hidden)]
            #[allow(non_snake_case)]
            fn #builder_hidden() -> ::mcp::Tool {
                #builder()
            }

            ::mcp::__private::inventory::submit! {
                ::mcp::__private::ToolRegistration { server: #server, build: #builder_hidden }
            }
        }
    } else {
        quote! {}
    };

    Ok(quote! {
        #function

        #[doc = #doc]
        #[must_use]
        #visibility fn #builder() -> ::mcp::Tool {
            ::mcp::Tool::new(#name) #(#chain)* .handle(#handler)
        }

        #registration
    })
}

/// Turn an `async fn` into an MCP tool.
///
/// The function's doc comment is the description. Arguments are `(ctx: ToolContext, args: A)`,
/// `(ctx: ToolContext)`, `(args: A)` or none, where `A: Deserialize + JsonSchema`; it returns
/// `ToolResult<R>` for any `R: IntoToolResult` (`String`, `Json<T>`, `CallToolResult`,
/// `FileOutput`...).
///
/// Options: `name = ".."`, `server = ".."` (default `"default"`), `title`, `description`,
/// `group`, `toolset = ".."` or `core`, `permission = ".."` or `permissions = [..]`,
/// `category = ".."`/`categories = [..]`, `read_only`, `writes`, `dangerous`,
/// `approval = "always" | "never" | "policy"`, `rate_limit = 10`, `destructive`, `idempotent`,
/// `open_world` (each also `= false`), and `register = false` to skip
/// `Server::discover`.
///
/// Next to the function it generates `<name>_tool() -> mcp::Tool`, which builds the tool.
#[proc_macro_attribute]
pub fn tool(attribute: TokenStream, item: TokenStream) -> TokenStream {
    let options = syn::parse_macro_input!(attribute as Options);
    let function = syn::parse_macro_input!(item as ItemFn);
    match expand(options, function) {
        Ok(tokens) => tokens.into(),
        Err(error) => error.to_compile_error().into(),
    }
}
