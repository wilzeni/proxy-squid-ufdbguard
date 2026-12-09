"""
proxy manager
Politica restritiva para edicao de ACLs ufdbGuard.

Permite:
- Alterar categorias referenciadas em pass.
- Adicionar ou remover categorias em pass.
- Alterar o operador ! nas categorias.
- Modificar comentarios na secao ACL.

Protege:
- Parametros globais, fontes e scripts.
- Declaracoes de categorias e domainlist.
- Definicoes de horarios.
- Estrutura das ACLs e seus grupos.
- Terminadores any/none das regras pass.
- Diretivas e estruturas desconhecidas.

Nao executa comandos nem modifica arquivos.
"""

import re


ACL_PATTERN = re.compile(
    r"^[ \t]*acl[ \t]*\{",
    re.MULTILINE,
)

CATEGORY_PATTERN = re.compile(
    r"^[ \t]*category[ \t]+"
    r"([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\{",
    re.MULTILINE,
)

TOKEN_PATTERN = re.compile(
    r'\s+'
    r'|#[^\n]*'
    r'|"(?:[^"\\\r\n]|\\[^\r\n])*"'
    r'|!?[A-Za-z_][A-Za-z0-9_-]*'
    r'|[{}]'
    r'|.',
    re.DOTALL,
)

IDENTIFIER_PATTERN = re.compile(
    r"!?[A-Za-z_][A-Za-z0-9_-]*"
)


def mask_non_code(content):
    """
    Oculta comentarios e strings, preservando
    as posicoes do restante do conteudo.
    """

    result = list(content)
    quote = None
    comment = False
    index = 0

    while index < len(content):
        char = content[index]

        if comment:
            if char == "\n":
                comment = False
            else:
                result[index] = " "

            index += 1
            continue

        if quote is not None:
            if char in "\r\n":
                raise ValueError("String nao terminada.")

            result[index] = " "

            if char == "\\":
                if index + 1 >= len(content):
                    raise ValueError("Escape incompleto.")

                if content[index + 1] in "\r\n":
                    raise ValueError(
                        "Continuacao de linha proibida."
                    )

                result[index + 1] = " "
                index += 2
                continue

            if char == quote:
                quote = None

        elif char == "#":
            comment = True
            result[index] = " "

        elif char in ("'", '"'):
            quote = char
            result[index] = " "

        elif char == "\\":
            raise ValueError(
                "Escape fora de string proibido."
            )

        elif ord(char) < 32 and char not in "\r\n\t":
            raise ValueError(
                "Caractere de controle proibido."
            )

        index += 1

    if quote is not None:
        raise ValueError("String nao terminada.")

    return "".join(result)


def split_configuration(content):
    """
    Separa a secao protegida da secao ACL.
    """

    masked = mask_non_code(content)

    matches = list(ACL_PATTERN.finditer(masked))

    if len(matches) != 1:
        raise ValueError(
            "Esperada exatamente uma secao ACL."
        )

    position = matches[0].start()

    return content[:position], content[position:]


def get_categories(protected_header):
    """
    Extrai as categorias declaradas na secao
    protegida da configuracao original.
    """

    masked = mask_non_code(protected_header)

    categories = [
        match.group(1)
        for match in CATEGORY_PATTERN.finditer(masked)
    ]

    if not categories:
        raise ValueError(
            "Nenhuma categoria foi identificada."
        )

    if len(categories) != len(set(categories)):
        raise ValueError(
            "Categorias duplicadas na configuracao."
        )

    return set(categories)


def tokenize_acl(content):
    """
    Divide a ACL em tokens.

    Comentarios e espacos sao ignorados.
    Strings entre aspas permanecem como tokens
    literais, para permitir comparacao exata.
    """

    tokens = []

    for match in TOKEN_PATTERN.finditer(content):
        token = match.group(0)

        if token.isspace() or token.startswith("#"):
            continue

        if token in ("{", "}"):
            tokens.append(token)
            continue

        if (
            token.startswith('"')
            and token.endswith('"')
            and len(token) >= 2
        ):
            tokens.append(token)
            continue

        if IDENTIFIER_PATTERN.fullmatch(token):
            tokens.append(token)
            continue

        raise ValueError(
            "Token nao autorizado na secao ACL: "
            + repr(token[:30])
        )

    return tokens


def build_acl_structure(tokens, categories):
    """
    Constroi uma representacao estrutural da ACL.

    Os seletores das listas pass podem variar.
    Todo o restante precisa permanecer identico.
    """

    structure = []
    clauses = 0
    index = 0

    while index < len(tokens):
        token = tokens[index]

        if token != "pass":
            structure.append(token)
            index += 1
            continue

        clauses += 1
        index += 1

        selected = set()
        selectors_count = 0

        while index < len(tokens):
            item = tokens[index]

            if item in ("any", "none"):
                structure.append(
                    ("PASS", item)
                )
                index += 1
                break

            # Somente categorias conhecidas
            # podem aparecer antes de any/none.
            category = (
                item[1:]
                if item.startswith("!")
                else item
            )

            if category not in categories:
                raise ValueError(
                    "Categoria nao autorizada "
                    "na lista pass: "
                    + item[:80]
                )

            if category in selected:
                raise ValueError(
                    "Categoria duplicada na lista pass: "
                    + category
                )

            selected.add(category)
            selectors_count += 1
            index += 1

        else:
            raise ValueError(
                "Lista pass sem terminador any/none."
            )

        if selectors_count > len(categories):
            raise ValueError(
                "Quantidade de categorias invalida."
            )

    if clauses == 0:
        raise ValueError(
            "Nenhuma regra pass encontrada."
        )

    return structure, clauses


def check_ufdb_edit_policy(current, proposed):
    """
    Autoriza somente modificacoes nas listas
    de categorias das regras pass existentes.
    """

    def reject(message):
        return {
            "ok": True,
            "allowed": False,
            "error": message,
        }

    if (
        not isinstance(current, str)
        or not isinstance(proposed, str)
    ):
        return reject(
            "As configuracoes devem ser texto."
        )

    if "\x00" in current or "\x00" in proposed:
        return reject(
            "Conteudo invalido."
        )

    try:
        current_header, current_acl = (
            split_configuration(current)
        )

        proposed_header, proposed_acl = (
            split_configuration(proposed)
        )

        # Protege todos os parametros globais,
        # fontes, categorias, scripts e horarios.
        if current_header != proposed_header:
            return reject(
                "Alteracao fora das ACLs nao autorizada."
            )

        categories = get_categories(current_header)

        current_tokens = tokenize_acl(current_acl)
        proposed_tokens = tokenize_acl(proposed_acl)

        current_structure, current_count = (
            build_acl_structure(
                current_tokens,
                categories,
            )
        )

        proposed_structure, proposed_count = (
            build_acl_structure(
                proposed_tokens,
                categories,
            )
        )

    except ValueError as error:
        return reject(str(error))

    if current_count != proposed_count:
        return reject(
            "Quantidade de regras pass alterada."
        )

    if current_structure != proposed_structure:
        return reject(
            "A estrutura das ACLs foi modificada. "
            "Somente categorias nas listas pass "
            "podem ser alteradas."
        )

    return {
        "ok": True,
        "allowed": True,
        "message": (
            "Alteracao permitida pela politica. "
            "Validacao do ufdbGuard ainda necessaria."
        ),
    }
